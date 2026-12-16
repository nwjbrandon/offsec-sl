#!/usr/bin/env bash
# PEN-200 Module 07 - SQL Injection Attacks lab setup helper.
# Builds and starts a LOCAL range: a pinned Kali attacker, a custom PHP app
# (carries the flags), a MySQL 8 backend and a PostgreSQL 16 backend. The web
# app is published to LOOPBACK ONLY (127.0.0.1); the databases are not published
# to the host at all. Safe to re-run.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the web image and starting all four containers..."
echo "    (first run pulls Kali + PHP + MySQL + PostgreSQL and builds, ~4-6 min)"
docker compose up -d --build

echo "[*] Waiting for MySQL to finish initialising the schema..."
for i in $(seq 1 60); do
  if docker exec pen200-m07-db mysqladmin ping -uroot -prootpw-local-only --silent >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Range is up. The deliberately vulnerable app is bound to 127.0.0.1 ONLY -
    reachable from THIS machine, never from your LAN.

    In scope:
      pen200-m07-web   (Acme Store)   host:      http://127.0.0.1:8080
                                      from Kali: http://pen200-m07-web/
      pen200-m07-db    (MySQL 8)      from Kali/app only (not published)
      pen200-m07-pgdb  (PostgreSQL)   from Kali/app only (not published)

    Work from the Kali container:
      docker exec -it pen200-m07-kali bash
      apt-get update && apt-get install -y sqlmap curl hydra hashcat
      # then target ONLY http://pen200-m07-web/...

    Give the databases ~20-30 seconds after "Up" to finish seeding.
    Begin at README Exercise 1. Target ONLY the host above.

    Tear down when done:
      ./teardown.sh        (or: docker compose down -v)

EOF

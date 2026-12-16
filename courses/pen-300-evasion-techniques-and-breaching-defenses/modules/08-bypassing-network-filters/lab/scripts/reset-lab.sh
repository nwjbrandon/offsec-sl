#!/usr/bin/env bash
# Tear down the Module 08 egress lab: stop/remove containers and both private networks, and delete
# the generated lab cert. Leaves the checked-in source/config files in place.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose down -v --remove-orphans
rm -f certs/c2.key certs/c2.crt
rmdir certs 2>/dev/null || true
echo "[+] lab torn down; re-run setup to start fresh"

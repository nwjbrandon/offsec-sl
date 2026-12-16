#!/usr/bin/env bash
# Build and start the Module 14 lab target, then drop you into the foothold shell.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Building and starting the lab target (unprivileged container)..."
docker compose up -d --build

echo "[*] Waiting for services..."
sleep 3
docker compose ps

cat <<'EOF'

[+] Lab is up.

    Foothold (low-privilege shell as 'student'):
        docker exec -it -u student pen200-m14-target bash

    SSH (used in the credential/key-harvest exercise), loopback only:
        ssh devops@127.0.0.1 -p 2222        # password or harvested key

    Goal: escalate to root and read /root/flag.txt (mode 600, root-only).

    Teardown when done:   ./teardown.sh
EOF

#!/bin/bash
# reset.sh - return this node to a clean state: tear down background tunnels/masters this session left,
# and truncate the lab logs. For a guaranteed-clean estate, prefer:  docker compose down -v && up -d.
# Run as root inside a container.
set -o pipefail
echo "[*] killing background ssh forwards / masters started in this container"
pkill -f 'ssh .*-[fNMDLR]' 2>/dev/null || true
pkill -f 'ssh-agent'       2>/dev/null || true

echo "[*] closing any stray control-master sockets"
rm -f /tmp/cm-* /tmp/ssh-* 2>/dev/null || true

echo "[*] truncating lab logs"
: > /var/log/auth.log 2>/dev/null || true
: > /var/log/http.log 2>/dev/null || true

echo "[+] reset complete. Re-run detect-pivot.sh (should show no relay) / detect-ssh.sh (empty log)."
echo "    Full clean: from the host, docker compose down -v && docker compose up -d"

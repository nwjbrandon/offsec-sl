#!/usr/bin/env bash
# PEN-103 Module 05 - Configuring Kali Linux lab setup helper.
# Builds and starts a local systemd-enabled Kali container, waits for init to
# settle, and tells you how to get in. Safe to re-run. Requires Docker with the
# Compose v2 plugin, and the ability to run a privileged container.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the lab image and starting the container (first run is slow)..."
docker compose up -d --build

echo "[*] Waiting for systemd to finish booting inside the container..."
for i in $(seq 1 30); do
  state="$(docker exec pen103-m05-kali systemctl is-system-running 2>/dev/null || true)"
  # 'running' is ideal; 'degraded' is fine (a unit or two may fail in a container).
  if [[ "$state" == "running" || "$state" == "degraded" ]]; then
    echo "[+] systemd is up (state: $state)."
    break
  fi
  sleep 1
  if [[ "$i" == "30" ]]; then
    echo "[!] systemd did not report ready in time. The container may still work;"
    echo "    check with: docker exec -it pen103-m05-kali systemctl is-system-running" >&2
  fi
done

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Ready. To enter the Kali lab, run:

      docker exec -it pen103-m05-kali bash

    You are root. Start by looking around (Exercise 1):

      ip -brief addr
      systemctl is-enabled ssh
      timedatectl

    When you are done, tear the lab down with:

      ./teardown.sh        (or: docker compose down)

EOF

#!/usr/bin/env bash
# PEN-103 Module 10 - Kali in the Enterprise lab setup.
#
# Builds and starts a 3-container fleet (control + node1 + node2), then wires up
# agentless SSH: it generates a lab-only SSH keypair INSIDE the control
# container (so the private key keeps correct 0600 permissions) and injects the
# public key into each node's authorized_keys. Finally it proves Ansible can
# reach every node. Safe to re-run. Requires Docker with the Compose v2 plugin
# and outbound internet access (the nodes fetch packages from the Kali mirrors).
set -euo pipefail

cd "$(dirname "$0")"

CONTROL=pen103-m10-control
NODES=(pen103-m10-node1 pen103-m10-node2)

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building images and starting the fleet (first run is slow)..."
docker compose up -d --build

echo "[*] Fleet status:"
docker compose ps

echo "[*] Generating a lab-only SSH keypair inside the control node (if absent)..."
docker exec "$CONTROL" sh -c \
  'test -f /root/.ssh/lab_key || ssh-keygen -t ed25519 -N "" -C pen103-m10-lab -f /root/.ssh/lab_key >/dev/null'

PUB="$(docker exec "$CONTROL" cat /root/.ssh/lab_key.pub)"

echo "[*] Authorizing that key on each node..."
for n in "${NODES[@]}"; do
  docker exec "$n" sh -c \
    "mkdir -p /root/.ssh && chmod 700 /root/.ssh && printf '%s\n' '$PUB' > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys"
done

echo "[*] Waiting for the nodes' SSH to accept Ansible (up to ~30s)..."
ok=0
for i in $(seq 1 15); do
  if docker exec "$CONTROL" ansible nodes -m ping >/dev/null 2>&1; then
    ok=1; break
  fi
  sleep 2
done

if [[ "$ok" == "1" ]]; then
  echo "[+] Ansible reached every node:"
  docker exec "$CONTROL" ansible nodes -m ping
else
  echo "[!] Nodes did not answer Ansible yet. Enter the control node and retry:" >&2
  echo "      docker exec -it $CONTROL bash  ->  ansible nodes -m ping" >&2
fi

cat <<'EOF'

[+] Ready. Drive the fleet from the control node:

      docker exec -it pen103-m10-control bash
      # you land in /root/lab  (inventory.ini, site.yml, acme-recon-tools.ctl)

      ansible nodes -m ping            # Exercise 1
      debconf-set-selections --checkonly preseed.cfg   # Exercise 2 (after you write it)
      ansible-playbook site.yml        # Exercise 3

    When you are done:

      ./teardown.sh        (or: docker compose down)

EOF

#!/usr/bin/env bash
# PEN-200 Module 16 - The Metasploit Framework lab setup helper.
# Builds and starts a LOCAL range: a pinned Kali attacker (frontend only), an
# intentionally weak Tomcat app server (frontend + backend, the pivot point),
# and an nginx "internal" host reachable ONLY via the backend network. Safe to
# re-run.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the Tomcat app server and pulling pinned images..."
docker compose build
docker compose up -d

echo "[*] Waiting for Tomcat to come up (manager app)..."
for i in $(seq 1 30); do
  if curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/manager/html \
       | grep -q '401'; then
    echo "[+] Tomcat Manager is answering (401 = auth required, as expected)."
    break
  fi
  sleep 2
done

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Range is up.

    ATTACKER (frontend network only):
      docker exec -it pen200-m16-kali bash
      # one-time: install the tooling (needs network once)
      apt-get update && apt-get install -y metasploit-framework nmap curl

      # from kali the targets resolve by alias:
      #   appserver.lab:8080   -> the Tomcat app server (your first target)
      #   internal.lab:80       -> UNREACHABLE from kali (pivot-only)

    HOST browser (optional, loopback only):
      http://127.0.0.1:8080/manager/html   (admin : tomcat)

    THE PIVOT: kali is NOT on the backend network, so `internal.lab` cannot be
    reached until you have a session on appserver and add a Metasploit route.

    Provided wordlists (mounted read-only in kali at /opt/wordlists):
      users.txt  passwords.txt

    All hosts, flags and credentials are SYNTHETIC and belong to this lab. Never
    point Metasploit at a system you do not own. Begin at README Exercise 1.

    Tear down when done:
      ./teardown.sh        (or: docker compose down)

EOF

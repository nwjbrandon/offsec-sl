#!/usr/bin/env bash
# PEN-200 Module 12 - Password Attacks lab setup helper.
# Starts a LOCAL, OFFLINE range: a pinned Kali attacker with ./hashes and
# ./wordlists mounted read-only, a local OpenSSH target (user operator) and an
# nginx HTTP Basic-auth target (user admin), both bound to LOOPBACK ONLY.
# Safe to re-run.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the SSH target and pulling pinned images..."
docker compose build
docker compose up -d

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Range is up. Targets are bound to 127.0.0.1 ONLY.

    ONLINE targets (brute force with hydra, from the kali container):
      SSH        sshtarget.lab:22    (host: ssh operator@127.0.0.1 -p 2222)
      HTTP auth  webauth.lab:80      (host: http://127.0.0.1:8088)

    ATTACKER:
      docker exec -it pen200-m12-kali bash
      # one-time: install the cracking + brute tooling (needs network once)
      apt-get update && apt-get install -y hashcat john hydra ncat openssh-client

      # provided (read-only) material:
      ls /opt/hashes       # ntlm.txt  mutated_ntlm.txt  rawmd5.txt  shadow.txt  secret.zip
      ls /opt/wordlists    # wordlist.txt  users.txt

    NOTE: hashcat on a CPU-only container prints a device warning and runs in
    CPU mode - fine for the tiny hashes in this lab. If hashcat refuses, add
    --force, or use john, which is CPU-native.

    All passwords and hashes are SYNTHETIC and belong to this lab. Never run any
    of these tools against a host you do not own. Begin at README Exercise 1.

    Tear down when done:
      ./teardown.sh        (or: docker compose down)

EOF

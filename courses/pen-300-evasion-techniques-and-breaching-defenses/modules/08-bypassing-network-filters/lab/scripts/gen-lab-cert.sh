#!/usr/bin/env bash
# Generate a self-signed TLS cert for the lab HTTPS C2 listener (attacker container).
# The cert is for the FAKE domains c2.evil.lab / allowed-cdn.lab and is a throwaway lab artefact,
# not a credential for any real system. Needs `openssl` on the host.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)/certs"
mkdir -p "$DIR"
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$DIR/c2.key" -out "$DIR/c2.crt" \
  -days 365 -subj "/CN=c2.evil.lab" \
  -addext "subjectAltName=DNS:c2.evil.lab,DNS:allowed-cdn.lab" >/dev/null 2>&1
echo "[+] wrote self-signed lab cert to $DIR (c2.crt / c2.key) - lab use only"

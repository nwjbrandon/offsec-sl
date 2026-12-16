#!/usr/bin/env bash
# PEN-200 Module 07 - SQL Injection Attacks lab teardown.
# Stops and removes the attacker, the web app, both databases, the shared
# OUTFILE volume (which may hold a webshell you dropped) and the private
# network. Add --purge to also delete the pulled/built images.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab containers, the shared volume and the network..."
# -v removes the 'dropzone' volume so any webshell written during the RCE
# exercise does not persist to the next run.
docker compose down -v

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the lab images as well..."
  docker rmi pen200-m07-web:1.0 || true
  docker rmi mysql:8.0.40 || true
  docker rmi postgres:16.4 || true
  docker rmi kalilinux/kali-rolling:latest || true
fi

echo "[+] Teardown complete."

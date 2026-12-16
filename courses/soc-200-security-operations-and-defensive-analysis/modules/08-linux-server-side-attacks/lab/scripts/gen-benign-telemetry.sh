#!/usr/bin/env bash
# SOC-200 Module 08 - generate BENIGN server-side-attack telemetry for the build-then-detect lab.
#
# DEFENSIVE / SAFE BY DESIGN. This script contains NO exploit, NO brute-force tool and NO reverse
# shell. It only drives your OWN local lab (docker-compose.yml) with harmless, representative actions
# so you can practise detecting them. Everything is tagged with the marker LABSIM-SSA.
#
# What it produces, mapped to the families in content.md:
#   1. BRUTE FORCE (T1110): a short burst of FAILED ssh logins (wrong password) against your own
#      ssh container on 127.0.0.1:2222, then one SUCCESSFUL login with the correct lab password -
#      i.e. "a failed burst that ends in a success", the exact shape you learn to detect.
#   2. WEB EXPLOIT + WEBSHELL (T1190 / T1505.003): copies the BENIGN marker webshell into the web
#      root and curls it, so your access log shows an off-manifest filename being requested and
#      (on a host running auditd) php spawns a single harmless `echo`.
#   3. REVERSE SHELL (T1059.004): wires a shell to a listener YOU start on localhost (nc -lvnp 4444)
#      and immediately exits - producing the auditd execve + outbound-socket shape WITHOUT contacting
#      anything off your machine. (Prints the exact, safe commands; does not run a persistent shell.)
#
# Usage:
#   docker compose up -d
#   ./scripts/gen-benign-telemetry.sh
# Requires: bash, curl, and either sshpass (preferred) or you answer the prompts. All localhost.

set -u
MARK="LABSIM-SSA"
SSH_HOST=127.0.0.1 ; SSH_PORT=2222 ; SSH_USER=labuser ; SSH_GOOD=labpass123
WEB=http://127.0.0.1:8080
WWWROOT="$(cd "$(dirname "$0")/../www" && pwd)"
SAMPLE_SHELL="$(cd "$(dirname "$0")/../samples" && pwd)/webshell-benign.php"

echo "[*] $MARK benign telemetry generator - all actions are local and harmless."

# --- 1. BENIGN SSH brute-force shape: a burst of failures, then one success -------------------
echo "[*] (1/3) Driving a BENIGN failed-then-success SSH pattern against ${SSH_HOST}:${SSH_PORT} ..."
if command -v sshpass >/dev/null 2>&1; then
  for i in 1 2 3 4 5; do
    sshpass -p "wrongpass_${i}" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
      -p "$SSH_PORT" "${SSH_USER}@${SSH_HOST}" true 2>/dev/null
    echo "    - sent failed attempt $i (expect 'Failed password' in the sshd container log)"
  done
  sshpass -p "$SSH_GOOD" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
    -p "$SSH_PORT" "${SSH_USER}@${SSH_HOST}" "echo $MARK successful login" 2>/dev/null
  echo "    - sent ONE successful login (expect 'Accepted password' - this is the 'burst ends in success')"
else
  echo "    ! sshpass not found. Run these by hand (enter a wrong password 5x, then '${SSH_GOOD}'):"
  echo "        ssh -p ${SSH_PORT} ${SSH_USER}@${SSH_HOST}"
fi
echo "    Read the result:  docker compose logs sshd | grep -E 'Failed|Accepted'"

# --- 2. BENIGN webshell drop + use ------------------------------------------------------------
echo "[*] (2/3) Dropping the BENIGN marker webshell into the web root and requesting it ..."
mkdir -p "$WWWROOT/uploads"
cp "$SAMPLE_SHELL" "$WWWROOT/uploads/status.php"
echo "    - wrote $WWWROOT/uploads/status.php (off-manifest .php; your web-root auditd watch should fire)"
curl -s "$WEB/uploads/status.php" >/dev/null && \
  echo "    - requested /uploads/status.php (expect an access-log hit on an off-manifest filename)"
echo "    Read the result:  grep uploads/status.php  <your access log>   (and ausearch -k webroot -i)"

# --- 3. BENIGN reverse-shell shape (localhost listener you control) ---------------------------
echo "[*] (3/3) Reverse-shell SHAPE without leaving your machine:"
echo "    In terminal A start a listener YOU own:   nc -lvnp 4444"
echo "    In terminal B run this LOCALHOST-only line (connects to 127.0.0.1, then exits):"
echo "        bash -c 'echo $MARK; exec 3<>/dev/tcp/127.0.0.1/4444; echo $MARK-probe >&3; exec 3>&-'"
echo "    This produces the auditd execve (bash -c .../dev/tcp...) + an outbound socket to 127.0.0.1"
echo "    that 'ss -tnp' will show - the reverse-shell telemetry shape, aimed only at your own listener."

echo "[*] Done. Now triage: ./scripts/triage.sh  (or the samples/ files if you have no auditd host)."

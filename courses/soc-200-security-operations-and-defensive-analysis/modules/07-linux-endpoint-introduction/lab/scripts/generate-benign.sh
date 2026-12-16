#!/usr/bin/env bash
# generate-benign.sh - SOC-200 Module 07
# Produce BENIGN endpoint activity so the learner can practise LOCATING it in the reproducible
# sources (auth log, shell history, process accounting, /proc). Nothing here is an attack; it is
# ordinary administration you then go find. Run INSIDE the container after setup-endpoint.sh:
#   docker compose exec endpoint bash /opt/lab/scripts/generate-benign.sh
set -euo pipefail

echo "[*] benign commands as deploy (fills shell history + process accounting)"
su - deploy -c 'id; uname -a; uptime; ls -la /home/deploy; cat /etc/hostname; history -w' || true

echo "[*] a benign sudo (fills auth.log with a sudo COMMAND= line)"
echo 'Sup3rSecret!' | sudo -S -u root -k true 2>/dev/null || true

echo "[*] a long-running process to inspect live via /proc (Exercise 4)"
sleep 600 &
SLEEP_PID=$!
echo "    started 'sleep 600' as PID ${SLEEP_PID} -- inspect it:"
echo "      cat /proc/${SLEEP_PID}/cmdline | tr '\\0' ' '; echo"
echo "      ls -l /proc/${SLEEP_PID}/exe"
echo "      cat /proc/${SLEEP_PID}/status | grep -E '^(Name|Pid|PPid|Uid|Gid)'"

echo "[*] a syslog marker you can grep for"
logger -p authpriv.info "soc200 lab: benign marker event by $(whoami)"

echo
echo "[i] now go find the above:"
echo "    grep -E 'sudo:|marker' /var/log/auth.log"
echo "    cat /home/deploy/.bash_history         # note: no timestamps unless HISTTIMEFORMAT was set"
echo "    lastcomm deploy 2>/dev/null | head     # if process accounting is available"

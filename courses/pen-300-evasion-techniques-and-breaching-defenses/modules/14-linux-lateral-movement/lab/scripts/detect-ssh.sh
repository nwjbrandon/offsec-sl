#!/bin/bash
# detect-ssh.sh - DEFENDER (Exercise 6). Parse this host's verbose sshd log for the lateral-movement
# tells: accepted-publickey logins with their SOURCE and key FINGERPRINT, logins sourced from another
# server (a relay/pivot rather than a workstation), and key fingerprints reused across accounts.
# Run it on EACH node (docker compose exec <svc> /opt/lab/scripts/detect-ssh.sh).
LOG="${1:-/var/log/auth.log}"
echo "=== $(hostname): accepted publickey logins (T1021.004) ==="
grep 'Accepted publickey' "$LOG" 2>/dev/null \
  || echo "(none yet - log in first)"

echo; echo "=== key fingerprints seen (same fp across hosts/users = REUSED key, T1552.004) ==="
grep -oE 'SHA256:[A-Za-z0-9+/=]+' "$LOG" 2>/dev/null | sort | uniq -c | sort -rn

echo; echo "=== [!] logins SOURCED FROM an internal server IP (172.29.*) = pivot, not a workstation ==="
grep 'Accepted publickey' "$LOG" 2>/dev/null | grep -E 'from 172\.29\.' \
  || echo "(no relay-sourced logins seen on this host)"

echo; echo "=== failed / disconnected (recon & dead-edge probing) ==="
grep -E 'Failed|Disconnected|Connection closed' "$LOG" 2>/dev/null | tail -n 10

echo; echo "note: multiplexed/hijacked sessions (T1563.001) produce NO 'Accepted publickey' line -"
echo "      an auth-log gap. Correlate with process tree / control sockets, not this log alone."

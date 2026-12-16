#!/bin/bash
# detect-pivot.sh - DEFENDER (Exercise 6). Identify a pivot/relay from live socket state. A relay holds
# BOTH an inbound SSH session and an outbound connection it is forwarding; a -D SOCKS pivot fans one
# session out to many internal destinations; -L/-D leave loopback listeners owned by ssh.
# Pure userspace (reads /proc) - works in the unprivileged container. conntrack is the VM-only add-on.
echo "=== $(hostname): established TCP (owning process) ==="
ss -tnp state established 2>/dev/null

INBOUND=$(ss -tnH state established '( sport = :22 )' 2>/dev/null | wc -l)
OUTBOUND=$(ss -tnH state established '( dport = :22 or dport = :8000 )' 2>/dev/null | wc -l)
echo
if [ "$INBOUND" -gt 0 ] && [ "$OUTBOUND" -gt 0 ]; then
  echo "[!] RELAY FINGERPRINT: this host holds inbound SSH ($INBOUND) AND outbound sessions ($OUTBOUND)"
  echo "    => it is forwarding/pivoting (T1021.004 / T1572)."
else
  echo "[*] no relay pattern right now (inbound=$INBOUND outbound=$OUTBOUND)"
fi

echo; echo "=== forwarded listeners on loopback (owned by ssh: -L local or -D SOCKS, T1572/T1090.001) ==="
ss -ltnp 2>/dev/null | grep -E '127\.0\.0\.1:(1080|8000|9001)' || echo "(none)"

echo; echo "=== SOCKS fan-out check: one ssh session -> many internal destinations? ==="
ss -tnH state established '( dport = :8000 )' 2>/dev/null | awk '{print $4" -> "$5}'

echo; echo "--- conntrack (VM / CAP_NET_ADMIN only; expected to fail in the default container) ---"
conntrack -L -p tcp --dport 22 2>/dev/null | head -n 20 \
  || echo "conntrack unavailable here: needs CAP_NET_ADMIN + host nf_conntrack. Use a VM (content.md)."

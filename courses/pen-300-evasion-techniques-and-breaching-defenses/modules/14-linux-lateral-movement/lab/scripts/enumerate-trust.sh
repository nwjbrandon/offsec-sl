#!/bin/bash
# enumerate-trust.sh - OPERATOR helper (Exercise 1). Harvest SSH trust on the current host and read it
# as an edge list: which keys exist, who can log in here, which hosts this account has reached, and
# which jump topology is pre-configured. Read-only; drops no artefacts of its own.
echo "=== identity ==="; id; hostname; echo "SSH_AUTH_SOCK=${SSH_AUTH_SOCK:-<none>}"

echo; echo "=== private keys on this host (T1552.004) ==="
find / -name 'id_*' ! -name '*.pub' 2>/dev/null

echo; echo "=== ~/.ssh contents ==="
ls -la ~/.ssh 2>/dev/null

echo; echo "=== ~/.ssh/config  (the labelled network map - note ProxyJump) ==="
cat ~/.ssh/config 2>/dev/null

echo; echo "=== ~/.ssh/known_hosts  (hosts this account has reached, T1018) ==="
cat ~/.ssh/known_hosts 2>/dev/null

echo; echo "=== ~/.ssh/authorized_keys  (who can log in AS this user, here) ==="
cat ~/.ssh/authorized_keys 2>/dev/null

echo; echo "=== key fingerprints (match these against auth logs across hosts to spot reuse) ==="
for k in ~/.ssh/*.pub; do [ -e "$k" ] && ssh-keygen -lf "$k" 2>/dev/null; done

echo; echo "=== agent keys (usable edges with no file to steal) ==="
ssh-add -l 2>/dev/null || echo "(no reachable agent)"

echo; echo "=== shell history: edges actually used ==="
grep -hE '\bssh\b|\bscp\b|\bsftp\b' ~/.bash_history /home/*/.bash_history 2>/dev/null

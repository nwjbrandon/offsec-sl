#!/bin/sh
# PEN-300 Module 14 node entrypoint. Prepares sshd, fixes perms on the planted trust material, and
# (on the target role) serves the fake loot over HTTP so the -L/-D forwarding exercises have something
# real to reach. Then runs sshd in the foreground, logging to /var/log/auth.log so the auth-log
# detections work in a bare container (on a real host these lines go to syslog/journald instead).
set -e

ssh-keygen -A >/dev/null 2>&1          # generate host keys on first boot
mkdir -p /run/sshd
chmod 700 /home/deploy/.ssh 2>/dev/null || true
chown -R deploy:deploy /home/deploy/.ssh 2>/dev/null || true
: > /var/log/auth.log 2>/dev/null || true

if [ "${ROLE}" = "target" ]; then
    # benign: a static file server over loopback+internal net holding the obviously-fake loot
    python3 -m http.server 8000 --directory /srv/loot >/var/log/http.log 2>&1 &
fi

echo "[*] node role=${ROLE:-unset} hostname=$(hostname) starting sshd (log: /var/log/auth.log)"
exec /usr/sbin/sshd -D -E /var/log/auth.log

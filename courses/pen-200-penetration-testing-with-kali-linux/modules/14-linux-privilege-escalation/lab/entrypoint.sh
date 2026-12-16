#!/bin/bash
# Start the services the lab relies on, then stay in the foreground.
set -e
mkdir -p /run/sshd
/usr/sbin/sshd                      # for the SSH-key-harvest pivot (port 22)
cron                                # root crontab drives the cron-abuse vector
echo "[pen200-m14] target up. foothold: docker exec -it -u student pen200-m14-target bash"
exec tail -f /dev/null

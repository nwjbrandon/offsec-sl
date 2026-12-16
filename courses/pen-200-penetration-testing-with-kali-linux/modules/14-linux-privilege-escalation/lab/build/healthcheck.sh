#!/bin/bash
# /opt/maintenance/healthcheck.sh
# Runs from root's crontab every minute. Shipped world-writable (the planted
# misconfiguration): anyone who can edit this file gets their code run as root.
# Default behaviour is a harmless disk/uptime log line.
echo "[$(date '+%F %T')] healthcheck: $(uptime -p 2>/dev/null) / $(df -h / | tail -1 | awk '{print $5}') used" >> /var/log/healthcheck.log

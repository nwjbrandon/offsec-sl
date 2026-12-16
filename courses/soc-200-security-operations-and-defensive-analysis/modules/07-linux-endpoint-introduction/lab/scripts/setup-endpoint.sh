#!/usr/bin/env bash
# setup-endpoint.sh - SOC-200 Module 07
# Install and start the Linux endpoint telemetry sources that ARE reproducible inside a plain
# Debian container, then print an honest note about the two that are not (auditd, journald).
# Run INSIDE the container as root:   docker compose exec endpoint bash /opt/lab/scripts/setup-endpoint.sh
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
    rsyslog openssh-server sudo acct procps iproute2 less ca-certificates

# --- a demo user whose activity we will log ---
id deploy >/dev/null 2>&1 || useradd -m -s /bin/bash deploy
echo 'deploy:Sup3rSecret!' | chpasswd
usermod -aG sudo deploy

# --- rsyslog: writes /var/log/auth.log and /var/log/syslog (no systemd, start the daemon directly) ---
mkdir -p /var/log
pkill rsyslogd 2>/dev/null || true
rsyslogd
sleep 1

# --- sshd: generates auth telemetry on each login attempt ---
mkdir -p /run/sshd
ssh-keygen -A >/dev/null 2>&1
# Allow password logins so you can reproduce the brute-force-then-success pattern in the lab.
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
pkill sshd 2>/dev/null || true
/usr/sbin/sshd

# --- process accounting (may be unavailable on some Docker kernels) ---
mkdir -p /var/log/account
if accton /var/log/account/pacct 2>/dev/null; then
    echo "[+] process accounting ON   -> lastcomm / sa"
else
    echo "[!] process accounting unavailable on this kernel (Docker Desktop LinuxKit often lacks"
    echo "    CONFIG_BSD_PROCESS_ACCT). Skip Exercise 5's live part and use the reasoning in the"
    echo "    content instead; the point stands."
fi

echo
echo "[+] rsyslog + sshd started. Prove the pipeline:"
echo "      logger -p authpriv.info 'soc200 test'   &&   tail -n1 /var/log/auth.log"
echo "      ssh deploy@localhost                     (wrong then right password: Sup3rSecret!)"
echo
echo "[i] auditd and journald are intentionally NOT started here:"
echo "    - auditd needs the HOST-WIDE kernel audit subsystem (CAP_AUDIT_CONTROL). Inside a"
echo "      container it cannot cleanly record container syscalls. Use samples/audit.log, or run"
echo "      the auditd exercises on a Linux VM you own (systemctl enable --now auditd + the rules"
echo "      in content.md's Detection section)."
echo "    - journald needs systemd as PID 1, which this slim image does not run. Use"
echo "      samples/journal.json, or a systemd-enabled VM."

#!/usr/bin/env bash
# PEN-103 Module 06 lab seeder — run ONCE inside the Kali container or VM.
#
#   docker compose exec kali /opt/lab/setup.sh      # container
#   sudo /path/to/lab/setup.sh                      # VM
#
# It installs the documentation/logging tools the module teaches, builds the
# man index, and seeds a few deterministic scenarios (a sample archive, auth
# events, and a broken service config) that the exercises investigate.
#
# Nothing here touches the network beyond apt, and every artifact is local.
set -euo pipefail

say() { printf '\n== %s ==\n' "$*"; }

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root (use sudo on a VM, or the container's root shell)." >&2
  exit 1
fi

LABHOME=/root/m06
mkdir -p "$LABHOME"

say "Installing documentation and logging tools"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# man-db: man/apropos/whatis   procps: vmstat   tldr: cheat sheets
# openssh-server: a real service to break in the diagnosis exercise
apt-get install -y -qq \
  man-db manpages less coreutils procps iproute2 tldr openssh-server >/dev/null

say "Building the man-page index (so apropos/whatis work)"
mandb -q || true

say "Seeding a sample archive for the 'find the flag' exercise"
mkdir -p "$LABHOME/payload"
printf 'alpha\n'  > "$LABHOME/payload/alpha.txt"
printf 'bravo\n'  > "$LABHOME/payload/bravo.txt"
printf 'the-secret-filename-you-must-list\n' > "$LABHOME/payload/charlie.conf"
tar -czf "$LABHOME/sample.tar.gz" -C "$LABHOME" payload
rm -rf "$LABHOME/payload"
echo "  created $LABHOME/sample.tar.gz"

say "Seeding authentication events for the log/journal exercise"
# Written to /var/log/auth.log (readable on any host) AND, when systemd is
# running, pushed into the journal via logger so journalctl finds them too.
STAMP_BASE="$(date '+%b %e')"
HOST="$(hostname)"
seed_auth() {
  {
    echo "$STAMP_BASE 08:14:02 $HOST sshd[2051]: Connection from 10.13.37.209 port 51210"
    echo "$STAMP_BASE 08:14:05 $HOST sshd[2051]: Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2"
    echo "$STAMP_BASE 08:14:09 $HOST sshd[2051]: Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2"
    echo "$STAMP_BASE 08:14:13 $HOST sshd[2051]: Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2"
    echo "$STAMP_BASE 08:14:17 $HOST sshd[2051]: Disconnected from invalid user admin 10.13.37.209 port 51210 [preauth]"
    echo "$STAMP_BASE 09:02:44 $HOST sudo:     student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/usr/bin/apt update"
  } >> /var/log/auth.log
}
mkdir -p /var/log
touch /var/log/auth.log
seed_auth
# If systemd/journald is present (typically on a VM), mirror events into the
# journal so the journalctl commands in the exercise return the same data.
if command -v logger >/dev/null && [ -d /run/systemd/system ]; then
  logger -t sshd -p auth.notice "Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2"
  logger -t sshd -p auth.notice "Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2"
  logger -t sshd -p auth.notice "Failed password for invalid user admin from 10.13.37.209 port 51210 ssh2"
  echo "  mirrored events into the systemd journal (systemd detected)"
else
  echo "  systemd not running here; use /var/log/auth.log (journalctl path is for a VM)"
fi

say "Seeding a BROKEN service config for the diagnosis exercise"
# A deliberately invalid sshd_config. On a VM you can actually try to start the
# service and read the real failure; in a container (no systemd) read the
# captured failure in $LABHOME/sshd-failure.log instead.
install -d -m 0755 "$LABHOME/etc-ssh"
cat > "$LABHOME/etc-ssh/sshd_config.broken" <<'EOF'
# Lab sshd_config with one deliberate defect.
Port 22
PermitRootLogin prohibit-password
PasswordAuthentication yes
# The next line is malformed: a numeric option given no value.
MaxAuthTries
X11Forwarding no
Subsystem sftp /usr/lib/openssh/sftp-server
EOF
cat > "$LABHOME/sshd-failure.log" <<'EOF'
-- Captured output of: sshd -t -f sshd_config.broken  (and the journal entry) --
sshd[3120]: /root/m06/etc-ssh/sshd_config.broken line 6: Missing argument.
sshd[3120]: fatal: Failed to parse config file /root/m06/etc-ssh/sshd_config.broken
systemd[1]: ssh.service: Main process exited, code=exited, status=255/EXCEPTION
systemd[1]: ssh.service: Failed with result 'exit-code'.
EOF
echo "  created $LABHOME/etc-ssh/sshd_config.broken and $LABHOME/sshd-failure.log"

say "Setup complete"
cat <<EOF

  Lab artifacts live under: $LABHOME
    sample.tar.gz               (Exercise 2)
    /var/log/auth.log           (Exercise 5 — appended events)
    etc-ssh/sshd_config.broken  (Exercise 6)
    sshd-failure.log            (Exercise 6, container fallback capture)

  Record your findings in $LABHOME/findings.txt and, for Exercise 7, write
  $LABHOME/help-request.md, then run /opt/lab/check.sh to validate structure.
EOF

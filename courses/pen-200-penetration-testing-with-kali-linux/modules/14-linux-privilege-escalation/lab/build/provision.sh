#!/bin/bash
# provision.sh - run once at image-build time. Creates the users, flags and the
# six deliberate privilege-escalation misconfigurations. LOCAL LAB ONLY: every
# weakness below is intentional and must never exist on a real host.
set -eux

# --- users ------------------------------------------------------------------
# student = the low-privilege foothold the learner starts from.
# devops  = an intermediate account reached by credential/SSH-key harvesting.
useradd -m -s /bin/bash -u 1000 student
useradd -m -s /bin/bash -u 1001 devops
echo 'student:student' | chpasswd
echo 'devops:D3v0ps_Summer2024!' | chpasswd      # weak, and also leaked below

# --- flags ------------------------------------------------------------------
mkdir -p /root
echo 'PEN200-M14-ROOT{r00t_squash_suid_sud0_cr0n}' > /root/flag.txt
chown root:root /root/flag.txt
chmod 600 /root/flag.txt                          # root-only: proof of escalation

echo 'PEN200-M14-USER{devops_ssh_key_reuse}' > /home/devops/user.txt
chown devops:devops /home/devops/user.txt
chmod 600 /home/devops/user.txt                   # devops-only: proof of the pivot

# --- VECTOR 1: SUID bit on a GTFOBins binary --------------------------------
chmod u+s /usr/bin/find

# --- VECTOR 2a: Linux capability cap_setuid on a python copy -----------------
mkdir -p /opt/tools
cp "$(readlink -f "$(command -v python3)")" /opt/tools/pyadmin
setcap cap_setuid+ep /opt/tools/pyadmin

# --- VECTOR 2b: custom SUID binary vulnerable to a writable-PATH hijack -------
gcc -O2 -o /usr/local/bin/netcheck /tmp/build/netcheck.c
chown root:root /usr/local/bin/netcheck
chmod 4755 /usr/local/bin/netcheck

# --- VECTOR 3: passwordless sudo to a GTFOBins binary ------------------------
install -m 0600 /dev/stdin /etc/sudoers.d/10-student <<'EOF'
# student may tail the service log as root (looks harmless, is not: less shells out)
student ALL=(ALL) NOPASSWD: /usr/bin/less /var/log/sysmonitor.log
EOF
: > /var/log/sysmonitor.log
chmod 644 /var/log/sysmonitor.log

# --- VECTOR 4: world-writable script run by root's cron ----------------------
mkdir -p /opt/maintenance
install -m 0777 /tmp/build/healthcheck.sh /opt/maintenance/healthcheck.sh   # 0777 = the bug
install -m 0644 /dev/stdin /etc/cron.d/healthcheck <<'EOF'
# Root runs the maintenance health check every minute.
* * * * * root /opt/maintenance/healthcheck.sh
EOF
: > /var/log/healthcheck.log
chmod 666 /var/log/healthcheck.log

# --- VECTOR 5: credential + SSH private-key harvesting -> devops --------------
# devops authorises an SSH key whose PRIVATE half is left in a world-readable backup.
mkdir -p /home/devops/.ssh
ssh-keygen -t ed25519 -N '' -C 'devops@debian-fileserver' -f /home/devops/.ssh/id_devops
cat /home/devops/.ssh/id_devops.pub > /home/devops/.ssh/authorized_keys
chown -R devops:devops /home/devops/.ssh
chmod 700 /home/devops/.ssh
chmod 600 /home/devops/.ssh/authorized_keys
# the leak: a readable "backup" of the private key
mkdir -p /srv/backups
cp /home/devops/.ssh/id_devops /srv/backups/id_devops.bak
chmod 644 /srv/backups/id_devops.bak
# a second leak: an old web config backup with the devops password in cleartext
mkdir -p /var/www/html
install -m 0644 /dev/stdin /var/www/html/config.php.bak <<'EOF'
<?php
// legacy backup - DO NOT SHIP
$DB_HOST = 'localhost';
$DB_USER = 'devops';
$DB_PASS = 'D3v0ps_Summer2024!';   // reused for the system account
?>
EOF
# devops -> root: passwordless sudo to an editor (GTFOBins shell-out)
install -m 0600 /dev/stdin /etc/sudoers.d/20-devops <<'EOF'
devops ALL=(ALL) NOPASSWD: /usr/bin/vim
EOF

# --- VECTOR 6 (identify-only): kernel + NFS artefacts ------------------------
# A container shares the HOST kernel, so uname is misleading and no kernel
# exploit is run here. This planted build note gives a concrete version string
# to practise CVE identification against.
mkdir -p /opt/notes
install -m 0644 /dev/stdin /opt/notes/system-build.txt <<'EOF'
Build record (decommissioned image - for inventory only)
  Distribution : Ubuntu 16.04.4 LTS
  Kernel       : 4.4.0-116-generic #140-Ubuntu x86_64
  sudo         : 1.8.16
  Note: this host predates several well-known local-root CVEs. Identify them;
        do NOT run kernel exploits in the lab (shared host kernel).
EOF
# NFS root-squash artefact to read and reason about (no NFS server runs here).
install -m 0644 /dev/stdin /etc/exports <<'EOF'
# Intentional misconfiguration: no_root_squash lets a remote root keep uid 0.
/srv/share   192.168.56.0/24(rw,sync,no_root_squash,no_subtree_check)
EOF
mkdir -p /srv/share
chmod 755 /srv/share

# --- noise so enumeration is realistic --------------------------------------
echo 'export PATH=$PATH' >> /home/student/.bashrc
echo '# reminder: ask devops for the app db creds' >> /home/student/.bash_history
chown student:student /home/student/.bash_history
mkdir -p /run/sshd
echo "provision complete"

#!/usr/bin/env bash
# PEN-103 Module 03 - practice filesystem seeder.
# Builds a deterministic directory tree under /root/pen103 to practise on.
# Run it INSIDE the Kali container (setup.sh does this for you). Re-running
# resets the tree to a known-good state, so it is safe to run again anytime.
set -euo pipefail

BASE=/root/pen103

echo "[*] (Re)building practice tree at ${BASE} ..."
rm -rf "${BASE}"
mkdir -p "${BASE}"/{notes,logs,configs,data,scripts}

# --- notes/ : plain text for navigation, cat, head/tail ---------------------
cat > "${BASE}/notes/day1.txt" <<'EOF'
Day 1 notes
- installed Kali
- learned pwd, cd, ls
- the prompt ends in # because I am root
EOF

cat > "${BASE}/notes/day2.txt" <<'EOF'
Day 2 notes
- grep searches INSIDE files
- find searches FOR files
- pipes join commands with |
EOF

# a hidden file (name starts with a dot) for the ls -a exercise
cat > "${BASE}/notes/.scratch.txt" <<'EOF'
hidden scratch pad - only visible with ls -a
remember: redirection > overwrites, >> appends
EOF

# --- logs/ : a token to grep for, plus repeated IPs for the uniq pipeline ---
cat > "${BASE}/logs/auth.log" <<'EOF'
Dec 16 09:00:01 kali sshd[1001]: Server listening on 0.0.0.0 port 22
Dec 16 09:01:10 kali sshd[1002]: Failed password for root from 10.0.0.5 port 50122
Dec 16 09:01:14 kali sshd[1003]: Failed password for root from 10.0.0.5 port 50125
Dec 16 09:01:19 kali sshd[1004]: Failed password for admin from 10.0.0.12 port 51880
Dec 16 09:02:02 kali sshd[1005]: Failed password for root from 10.0.0.5 port 50130
Dec 16 09:02:40 kali sshd[1006]: Failed password for test from 10.0.0.9 port 44010
Dec 16 09:03:05 kali sshd[1007]: Accepted password for kali from 10.0.0.2 port 52990
Dec 16 09:03:06 kali sshd[1007]: session TOKEN=KLCP-7Q2F-ALPHA issued for kali
Dec 16 09:05:11 kali sshd[1008]: Failed password for admin from 10.0.0.12 port 51901
EOF

cat > "${BASE}/logs/system.log" <<'EOF'
Dec 16 08:59:00 kali systemd[1]: Reached target multi-user.target
Dec 16 09:00:00 kali kernel: EDAC amd64: detection enabled
Dec 16 09:04:00 kali cron[900]: (root) CMD (run daily job)
EOF

# --- configs/ : permission targets -----------------------------------------
cat > "${BASE}/configs/app.conf" <<'EOF'
# application config
listen_port = 8080
log_level = info
EOF

# a "secret" that starts world-readable (644) and must be locked to 600
cat > "${BASE}/configs/secret.key" <<'EOF'
PRIVATE-KEY-MATERIAL-DO-NOT-SHARE
EOF
chmod 644 "${BASE}/configs/secret.key"

# a world-writable file to be discovered with  find -perm -o+w
cat > "${BASE}/configs/shared.tmp" <<'EOF'
anyone can write to me - that is a problem
EOF
chmod 666 "${BASE}/configs/shared.tmp"

# --- data/ : a CSV, a port list, and one large file for  find -size --------
cat > "${BASE}/data/hosts.csv" <<'EOF'
host,ip,role
web01,10.0.0.10,web
db01,10.0.0.20,database
jump01,10.0.0.2,bastion
EOF

cat > "${BASE}/data/ports.txt" <<'EOF'
22
80
443
8080
3306
EOF

# ~1.5 MB file so  find -size +1M  has exactly one match in this tree
head -c 1500000 /dev/zero > "${BASE}/data/bigfile.dat"

# --- scripts/ : a script that needs the execute bit ------------------------
cat > "${BASE}/scripts/hello.sh" <<'EOF'
#!/usr/bin/env bash
echo "hello from the pen103 lab"
EOF
chmod 644 "${BASE}/scripts/hello.sh"   # deliberately NOT executable yet

echo "[+] Practice tree ready. Start exploring with:  cd ${BASE} && ls -R"

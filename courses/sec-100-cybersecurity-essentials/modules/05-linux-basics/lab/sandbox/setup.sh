#!/bin/bash
# Plants the lab scenario at image build time. Runs as root.
# All flag strings here are original to this course; they are not from any
# OffSec material.
set -euo pipefail

echo "[setup] creating users and groups"
groupadd -g 1003 staff2 2>/dev/null || true   # a shared group for later exercises
# The learner account (regular, unprivileged; NO sudo on purpose).
useradd -m -u 1001 -s /bin/bash -G staff2 analyst
# A service account that runs the background health check.
useradd -r -u 1500 -s /usr/sbin/nologin -c "ACME backup service" svc-backup
# A dormant account left behind during an audit -- its comment hides a flag
# so the learner has a reason to read /etc/passwd (Exercise 7).
useradd -r -u 1501 -s /usr/sbin/nologin \
    -c "legacy sync account FLAG{account_audit_is_a_habit}" svc-legacy

echo "[setup] Exercise 1: a file hidden deep in the FHS"
mkdir -p /usr/share/misc/.cache
cat > /usr/share/misc/.cache/orientation.txt <<'EOF'
If you can read this, you can navigate the filesystem.
FLAG{fhs_nav_explorer}
EOF
chmod 644 /usr/share/misc/.cache/orientation.txt

echo "[setup] Exercise 2: a report the owner locked themselves out of"
mkdir -p /home/analyst/reports
cat > /home/analyst/reports/quarterly.txt <<'EOF'
Q4 security review -- restricted.
FLAG{permission_restored}
EOF
chown -R analyst:analyst /home/analyst/reports
# Owner can fix this with chmod; nobody can read it as shipped.
chmod 000 /home/analyst/reports/quarterly.txt

echo "[setup] Exercise 3: a seeded web access log"
mkdir -p /var/log/acme
ACCESS=/var/log/acme/access.log
: > "$ACCESS"
# Normal-ish traffic plus a burst of failed logins (401) from one noisy IP,
# and exactly one line that leaks a session token.
cat >> "$ACCESS" <<'EOF'
10.0.0.5 - - [16/Dec/2026:08:59:01 +0000] "GET /index.html HTTP/1.1" 200 1043
10.0.0.9 - - [16/Dec/2026:08:59:04 +0000] "GET /about HTTP/1.1" 200 812
10.0.0.5 - - [16/Dec/2026:08:59:10 +0000] "GET /login HTTP/1.1" 200 640
203.0.113.77 - - [16/Dec/2026:09:00:01 +0000] "POST /login HTTP/1.1" 401 118
203.0.113.77 - - [16/Dec/2026:09:00:03 +0000] "POST /login HTTP/1.1" 401 118
10.0.0.9 - - [16/Dec/2026:09:00:05 +0000] "GET /dashboard HTTP/1.1" 200 2201
203.0.113.77 - - [16/Dec/2026:09:00:07 +0000] "POST /login HTTP/1.1" 401 118
198.51.100.23 - - [16/Dec/2026:09:00:09 +0000] "GET /index.html HTTP/1.1" 200 1043
203.0.113.77 - - [16/Dec/2026:09:00:12 +0000] "POST /login HTTP/1.1" 401 118
10.0.0.5 - - [16/Dec/2026:09:00:15 +0000] "GET /api/health HTTP/1.1" 200 2
203.0.113.77 - - [16/Dec/2026:09:00:18 +0000] "POST /login HTTP/1.1" 401 118
203.0.113.77 - - [16/Dec/2026:09:00:21 +0000] "POST /login HTTP/1.1" 401 118
198.51.100.23 - - [16/Dec/2026:09:00:24 +0000] "GET /about HTTP/1.1" 200 812
203.0.113.77 - - [16/Dec/2026:09:00:27 +0000] "POST /login HTTP/1.1" 401 118
10.0.0.9 - - [16/Dec/2026:09:00:30 +0000] "GET /dashboard HTTP/1.1" 200 2201
203.0.113.77 - - [16/Dec/2026:09:00:33 +0000] "POST /login HTTP/1.1" 200 980
10.0.0.5 - - [16/Dec/2026:09:00:36 +0000] "GET /account?token=FLAG{log_token_hunter} HTTP/1.1" 200 500
198.51.100.23 - - [16/Dec/2026:09:00:39 +0000] "GET /dashboard HTTP/1.1" 500 73
10.0.0.9 - - [16/Dec/2026:09:00:42 +0000] "GET /logout HTTP/1.1" 200 120
10.0.0.5 - - [16/Dec/2026:09:00:45 +0000] "GET /index.html HTTP/1.1" 200 1043
EOF
chmod 644 "$ACCESS"

echo "[setup] Exercise 4 and capstone: a SUID helper and root-only secrets"
# A copy of cat with the SUID bit set -- runs as root no matter who calls it.
cp /bin/cat /usr/local/bin/pcat
chown root:root /usr/local/bin/pcat
chmod 4755 /usr/local/bin/pcat
# Root-only flag that pcat can read but a normal user cannot.
cat > /root/suid_flag.txt <<'EOF'
Reached through a SUID-root binary -- this is how privilege escalation feels.
FLAG{suid_bit_is_powerful}
EOF
chmod 600 /root/suid_flag.txt
# Capstone vault, named by the app config below.
mkdir -p /root/vault
cat > /root/vault/final.txt <<'EOF'
You navigated, fixed permissions, parsed logs, inspected a process,
and chained a SUID read. That is day-one Linux competence.
FLAG{linux_fundamentals_complete}
EOF
chmod 600 /root/vault/final.txt
chmod 700 /root/vault

echo "[setup] Exercise 6: an employee CSV for text-tool practice"
mkdir -p /opt/acme/data
cat > /opt/acme/data/employees.csv <<'EOF'
id,name,department,role,email,note
1,Alice Chen,engineering,developer,alice@acme.test,-
2,Ben Osei,engineering,developer,ben@acme.test,-
3,Carla Diaz,sales,manager,carla@acme.test,-
4,Dmitri Volkov,engineering,sre,dmitri@acme.test,-
5,Evelyn Park,sales,rep,evelyn@acme.test,-
6,Farid Haddad,security,analyst,farid@acme.test,-
7,Dana Reed,security,ciso,dana@acme.test,FLAG{csv_filtered_by_awk}
8,Grace Lin,engineering,developer,grace@acme.test,-
EOF
chmod 644 /opt/acme/data/employees.csv

echo "[setup] capstone: an app config that points to the log and the vault"
cat > /opt/acme/app.conf <<'EOF'
# ACME application configuration
app_name   = acme-portal
listen_port = 8080
audit_log   = /var/log/acme/access.log
# The secrets vault is only readable by root. Find a way to read it.
vault_file  = /root/vault/final.txt
EOF
chmod 644 /opt/acme/app.conf
chown -R root:root /opt/acme

echo "[setup] Exercise 5: the background service script"
cat > /usr/local/bin/healthcheck <<'EOF'
#!/bin/bash
# Stub service. The real one would poll the app; here it just idles so the
# learner has a live process to inspect. The token is (deliberately) passed
# as an argument, which is visible to other users via ps and /proc.
exec -a "healthcheck --interval 30 --token FLAG{process_snooping_via_ps}" sleep infinity
EOF
chmod 755 /usr/local/bin/healthcheck

echo "[setup] a welcome note in the learner's home directory"
cat > /home/analyst/notes.txt <<'EOF'
Welcome to the SEC-100 Linux sandbox.

You are logged in as 'analyst' -- a normal, unprivileged user (no sudo).
Work through lab/README.md. Each exercise asks you to retrieve a FLAG{...}
string. There are eight. Good luck.
EOF
chown analyst:analyst /home/analyst/notes.txt
chmod 644 /home/analyst/notes.txt

echo "[setup] done"

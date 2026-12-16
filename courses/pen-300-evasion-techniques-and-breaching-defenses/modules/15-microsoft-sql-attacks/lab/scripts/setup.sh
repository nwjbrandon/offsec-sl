#!/usr/bin/env bash
# setup.sh - apply the vulnerable lab configuration. Runs on the client box after both SQL instances
# are healthy (docker compose handles the wait). Idempotent: safe to re-run.
set -euo pipefail

PRIMARY="sql-primary";   PRIMARY_SA="Str0ng!Primary#2022"
SECONDARY="sql-secondary"; SECONDARY_SA="Str0ng!Secondary#2022"
SQLCMD="/opt/mssql-tools18/bin/sqlcmd"
SQLDIR="/opt/lab/sql"

run() {  # run <host> <sa-password> <file>
  echo "[*] applying $3 on $1"
  "$SQLCMD" -S "$1" -U sa -P "$2" -C -N -b -i "$3"
}

# secondary first (the linked target), then primary (which links to it)
run "$SECONDARY" "$SECONDARY_SA" "$SQLDIR/init-secondary.sql"
run "$PRIMARY"   "$PRIMARY_SA"   "$SQLDIR/init-primary.sql"

cat <<'EOF'

[+] Lab ready. Credentials you have "recovered" (your starting foothold):
      sql-primary   app_user    / AppUserP@ss!     (low priv; db_owner of TRUSTWORTHY SalesDB)
      sql-primary   svc_reports / R3ports!Pass     (low priv; can IMPERSONATE sa)
    SA passwords (you own these boxes; for setup/detection, not part of the attack path):
      sql-primary   sa / Str0ng!Primary#2022       sql-secondary  sa / Str0ng!Secondary#2022

    Start attacking from this client box, e.g.:
      /opt/lab/scripts/connect.sh app_user
      # or: mssqlclient.py 'app_user:AppUserP@ss!@sql-primary' -port 1433
EOF

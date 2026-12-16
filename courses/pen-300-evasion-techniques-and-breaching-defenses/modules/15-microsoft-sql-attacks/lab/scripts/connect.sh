#!/usr/bin/env bash
# connect.sh - open an interactive sqlcmd session as one of the lab principals, against a chosen host.
# Usage: connect.sh <principal> [host]
#   principal: app_user | svc_reports | sa-primary | sa-secondary
#   host:      sql-primary (default) | sql-secondary
set -euo pipefail
SQLCMD="/opt/mssql-tools18/bin/sqlcmd"
HOST="${2:-sql-primary}"

case "${1:-app_user}" in
  app_user)     USER="app_user";    PASS="AppUserP@ss!" ;;
  svc_reports)  USER="svc_reports"; PASS="R3ports!Pass" ;;
  sa-primary)   USER="sa";          PASS="Str0ng!Primary#2022";   HOST="sql-primary" ;;
  sa-secondary) USER="sa";          PASS="Str0ng!Secondary#2022"; HOST="sql-secondary" ;;
  *) echo "unknown principal: $1 (app_user|svc_reports|sa-primary|sa-secondary)"; exit 1 ;;
esac

echo "[*] sqlcmd -> $HOST as $USER   (-C trust dev cert, -N encrypt)"
exec "$SQLCMD" -S "$HOST" -U "$USER" -P "$PASS" -C -N

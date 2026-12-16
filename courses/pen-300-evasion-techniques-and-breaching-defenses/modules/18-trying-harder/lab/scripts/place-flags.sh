#!/usr/bin/env bash
# place-flags.sh - game-master helper for the Module 18 "Trying Harder" mock exam.
# Plants the Linux SQL-host flag from flags.manifest. Benign: writes one small text file with a random
# token and restricts it (chmod 600, owned by the MSSQL service user) so it needs that context to read.
#
# Run as root on the Linux MSSQL host AFTER hardening + snapshot. Review before running - never run a
# script you have not read, even in your own lab.
#
# Usage: sudo ./place-flags.sh ./flags.manifest [mssql_service_user]
set -euo pipefail

MANIFEST="${1:-./flags.manifest}"
MSSQL_USER="${2:-mssql}"

[ -f "$MANIFEST" ] || { echo "Manifest not found: $MANIFEST" >&2; exit 1; }
HOST="$(hostname -s)"
placed=0

# Select non-comment, non-section lines whose os field is 'linux' and host matches this box.
while IFS='|' read -r id points os host path access note; do
  id="$(echo "$id" | xargs)"; os="$(echo "$os" | xargs)"
  host="$(echo "$host" | xargs)"; path="$(echo "$path" | xargs)"
  [ -z "${id:-}" ] && continue
  case "$id" in \#*|\[*) continue;; esac
  [ "$os" = "linux" ] || continue
  [ "$host" = "$HOST" ] || continue

  token="$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  dir="$(dirname "$path")"
  mkdir -p "$dir"
  printf 'OSEP-MOCK-%s:%s\n' "$id" "$token" > "$path"
  chmod 600 "$path"
  if id "$MSSQL_USER" >/dev/null 2>&1; then
    chown "$MSSQL_USER":"$MSSQL_USER" "$path" || echo "warn: could not chown to $MSSQL_USER; set owner manually"
  else
    echo "warn: user '$MSSQL_USER' not found; file left root:root chmod 600 - adjust to your MSSQL service user"
  fi
  echo "[+] Placed $id at $path (owner: $MSSQL_USER, mode 600)"
  placed=$((placed+1))
done < "$MANIFEST"

echo
echo "Done. Placed $placed Linux flag(s) on $HOST. Do NOT read the contents now - retrieve them through the chain."

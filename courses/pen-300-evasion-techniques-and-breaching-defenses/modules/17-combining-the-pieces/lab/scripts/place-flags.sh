#!/usr/bin/env bash
# Game-master helper for the PEN-300 Module 17 capstone: plants the Linux/SQL-host objective flag(s)
# on a host you own, from flags.manifest. BENIGN: it only writes a small text file containing a random
# token into the documented path. It performs NO attack.
#
# Run during lab SETUP, as root (or the SQL service user, for the SQL data-dir flag), on your own
# GOAD SQL/Linux host or the fallback Ubuntu VM. For YOUR OWN hosts only.
#
# Usage: sudo ./place-flags.sh [path/to/flags.manifest] [host-role-substring]
#   host-role-substring defaults to "mssql" (matches the SQL/Linux flag rows).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
manifest="${1:-$here/flags.manifest}"
role="${2:-mssql}"

[ -f "$manifest" ] || { echo "manifest not found: $manifest" >&2; exit 1; }

gen_token() {
  # PEN300-M17{<24 hex>}
  printf 'PEN300-M17{%s}' "$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
}

planted=0
while IFS= read -r line; do
  line="${line#"${line%%[![:space:]]*}"}"      # ltrim
  [ -z "$line" ] && continue
  case "$line" in \#*) continue ;; esac

  id="$(printf '%s' "$line"  | awk -F'|' '{gsub(/^ +| +$/,"",$1); print $1}')"
  host="$(printf '%s' "$line" | awk -F'|' '{gsub(/^ +| +$/,"",$2); print $2}')"
  path="$(printf '%s' "$line" | awk -F'|' '{gsub(/^ +| +$/,"",$3); print $3}')"

  # only unix-style absolute paths, and only matching host role
  case "$path" in /*) : ;; *) continue ;; esac
  case "$host$id$line" in *"$role"*) : ;; *) continue ;; esac

  mkdir -p "$(dirname "$path")"
  gen_token > "$path"
  echo "[+] planted $id -> $path"
  planted=$((planted+1))
done < "$manifest"

if [ "$planted" -eq 0 ]; then
  echo "[!] no flags matched role '$role'. For GOAD SQL flag, edit the manifest's <SQL data dir> or" >&2
  echo "    run place-flags.ps1 on the Windows SQL host instead." >&2
else
  echo "[+] done: $planted flag(s) planted. Do not read their values now."
fi

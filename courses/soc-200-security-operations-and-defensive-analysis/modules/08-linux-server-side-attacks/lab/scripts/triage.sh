#!/usr/bin/env bash
# SOC-200 Module 08 - READ-ONLY triage helper. Runs the detection queries from content.md against
# either your live telemetry or the synthetic samples/. It DETECTS; it changes nothing.
#
# Usage:
#   ./scripts/triage.sh samples          # run against the shipped synthetic logs (no Docker needed)
#   ./scripts/triage.sh auth  <file>     # SSH brute-force-ending-in-success detector on an auth log
#   ./scripts/triage.sh web   <file>     # off-manifest / cmd= webshell hits in an nginx access log
#   ./scripts/triage.sh exec             # auditd execve with a web-server parent (live auditd host)

set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
S="$HERE/samples"
WEBPARENTS='php-fpm|nginx|apache2|httpd'

auth_detect() {  # arg: auth log file
  local f="$1"
  echo "== SSH: failed-login counts per source IP =="
  grep -E "Failed password" "$f" | grep -oE 'from [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn
  echo
  echo "== SSH: successes, and whether a source that failed a lot later SUCCEEDED (the compromise) =="
  grep -E "Accepted (password|publickey)" "$f" | while read -r line; do
    ip=$(echo "$line" | grep -oE 'from [0-9.]+' | awk '{print $2}')
    fails=$(grep -E "Failed password" "$f" | grep -c "$ip")
    printf '  %-16s accepted;  prior failures from this IP: %s  %s\n' \
      "$ip" "$fails" "$([ "${fails:-0}" -ge 5 ] && echo '<-- BRUTE-FORCE SUCCESS, investigate')"
  done
}

web_detect() {  # arg: nginx access log file
  local f="$1"
  echo "== WEB: requests to likely-off-manifest .php outside index/about, or carrying cmd= =="
  grep -E '\.php' "$f" | grep -Ev 'index\.php|about\.php|products\.php|search\.php' \
    | grep -E 'cmd=|c=|\.php' | grep -v '^#'
  echo
  echo "== WEB: automation user-agents (curl/python/scanners) =="
  grep -Ei 'curl|python-requests|nikto|sqlmap|nmap' "$f" | grep -v '^#'
}

exec_detect() {  # live auditd host
  echo "== AUDITD: execve records whose PARENT is a web server (the RCE signal) =="
  echo "   (resolving parents; a hit here means 'a web request became a command')"
  ausearch -k exec -i --start recent 2>/dev/null | awk -v p="$WEBPARENTS" '
    /type=SYSCALL/ { ppid=""; for(i=1;i<=NF;i++) if($i ~ /^ppid=/){split($i,a,"=");ppid=a[2]} }
    /type=PROCTITLE/ { print "  ppid="ppid"  "$0 }
  '
  echo "   Tip: manually resolve each ppid:  cat /proc/<ppid>/comm   (expect php-fpm/nginx if RCE)"
}

case "${1:-}" in
  samples)
    echo "### AUTH ###";  auth_detect "$S/auth.log"; echo
    echo "### WEB  ###";  web_detect  "$S/nginx-access.log"; echo
    echo "### EXEC ### (from the synthetic auditd sample - look for ppid=711 = php-fpm) ###"
    grep -E 'ppid=711|proctitle=' "$S/auditd-execve.log" | grep -v '^#'
    ;;
  auth) auth_detect "${2:?give an auth log path}" ;;
  web)  web_detect  "${2:?give an access log path}" ;;
  exec) exec_detect ;;
  *) grep -E '^#( |!)' "$0" | sed 's/^# \{0,1\}//' ; exit 1 ;;
esac

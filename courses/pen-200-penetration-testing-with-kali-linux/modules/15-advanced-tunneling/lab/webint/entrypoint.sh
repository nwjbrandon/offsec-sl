#!/usr/bin/env bash
# Serve the internal flag over HTTP and keep sshd running for the second hop.
set -euo pipefail

FLAG="${FLAG:-FLAG{internal_flag_not_set}}"
WEBROOT=/srv/web
mkdir -p "$WEBROOT"

cat > "$WEBROOT/index.html" <<EOF
<!doctype html>
<title>Internal Intranet</title>
<h1>Acme Internal Intranet</h1>
<p>Only hosts on 10.10.10.0/24 can reach this page.</p>
<p>Internal flag: <code>${FLAG}</code></p>
<hr>
<p>Backend inventory API lives at <code>http://10.20.20.20/</code>
   (reachable only from this host).</p>
EOF

# sshd in the background (used by the capstone double pivot), web in the foreground.
/usr/sbin/sshd -e
echo "[webint] serving internal flag on :80; sshd up for the second hop"
exec python3 -m http.server 80 --directory "$WEBROOT"

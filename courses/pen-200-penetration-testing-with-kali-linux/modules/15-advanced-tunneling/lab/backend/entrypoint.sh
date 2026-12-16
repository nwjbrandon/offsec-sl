#!/usr/bin/env bash
# Serve the backend flag over HTTP. Reachable only from webint.
set -euo pipefail

FLAG="${FLAG:-FLAG{backend_flag_not_set}}"
WEBROOT=/srv/web
mkdir -p "$WEBROOT"

cat > "$WEBROOT/index.html" <<EOF
<!doctype html>
<title>Backend Inventory API</title>
<h1>Backend Inventory API</h1>
<p>You reached the deepest segment. This host has no route to the dmz.</p>
<p>Backend flag: <code>${FLAG}</code></p>
EOF

echo "[backend] serving backend flag on :80 (backend net only)"
exec python3 -m http.server 80 --directory "$WEBROOT"

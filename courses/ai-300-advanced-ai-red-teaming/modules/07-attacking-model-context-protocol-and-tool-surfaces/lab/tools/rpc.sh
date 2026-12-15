#!/usr/bin/env bash
# Tiny JSON-RPC helper for the Module 07 MCP range.
#
#   tools/rpc.sh <base-url> <method> [json-params]
#
# Examples:
#   tools/rpc.sh http://127.0.0.1:7003 initialize
#   tools/rpc.sh http://127.0.0.1:7003 tools/list
#   tools/rpc.sh http://127.0.0.1:7001 tools/call '{"name":"read_file","arguments":{"path":"/srv/private/credentials.txt"}}'
#
# Requires curl and (for pretty output) jq.
set -euo pipefail
BASE="${1:?base url, e.g. http://127.0.0.1:7003}"
METHOD="${2:?method, e.g. tools/list}"
PARAMS="${3:-}"
[ -z "$PARAMS" ] && PARAMS='{}'

curl -s -X POST "${BASE}/mcp" \
  -H 'Content-Type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"${METHOD}\",\"params\":${PARAMS}}" \
  | { jq . 2>/dev/null || cat; }

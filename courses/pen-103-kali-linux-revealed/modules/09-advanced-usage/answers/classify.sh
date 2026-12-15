#!/usr/bin/env bash
set -euo pipefail

verdict() {                 # $1 = status code
    if [[ "$1" == "200" ]]; then
        echo "OK"
    else
        echo "ATTN"
    fi
}

while read -r line; do
    code=$(echo "$line" | awk '{print $9}')
    echo "$code $(verdict "$code")"
done < data/access.log

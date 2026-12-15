#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <file>" >&2
    exit 2
fi

file="$1"
if [[ ! -f "$file" ]]; then
    echo "error: no such file: $file" >&2
    exit 1
fi

lines=$(wc -l < "$file")
echo "$file has $lines lines"

#!/usr/bin/env bash
set -euo pipefail

name="$1"
today="$(date +%F)"
echo "Hello, ${name}! Today is ${today}"

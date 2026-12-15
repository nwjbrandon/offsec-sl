#!/usr/bin/env bash
# PEN-103 Module 09 - Exercise 7 reference solution.
# Usage: ./report.sh <access-log>
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <access-log>" >&2
    exit 2
fi
log="$1"
if [[ ! -r "$log" ]]; then
    echo "error: cannot read file: $log" >&2
    exit 1
fi

hr() { printf '%s\n' "----------------------------------------"; }

total_requests() { wc -l < "$1"; }
top_ips()        { awk '{print $1}' "$1" | sort | uniq -c | sort -rn | head -3; }
status_counts()  { awk '{print $9}' "$1" | sort | uniq -c | sort -rn; }

# Which IP (if any) is responsible for ALL of the 401 responses?
flag_brute_force() {
    local log="$1"
    local total_401 ips distinct top_ip top_count
    total_401=$(awk '$9==401' "$log" | wc -l)
    if [[ "$total_401" -eq 0 ]]; then
        echo "No 401 responses in this log."
        return
    fi
    # count 401s per source IP
    distinct=$(awk '$9==401 {print $1}' "$log" | sort -u | wc -l)
    top_ip=$(awk '$9==401 {print $1}' "$log" | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')
    top_count=$(awk '$9==401 {print $1}' "$log" | sort | uniq -c | sort -rn | head -1 | awk '{print $1}')
    if [[ "$distinct" -eq 1 ]]; then
        echo "POSSIBLE BRUTE FORCE: $top_ip owns all $total_401 of the 401 responses."
    else
        echo "401 responses span $distinct source IPs (top: $top_ip with $top_count); no single owner."
    fi
}

echo "Access-log report for: $log"
hr
echo "Total requests: $(total_requests "$log")"
hr
echo "Top 3 client IPs (count IP):"
top_ips "$log"
hr
echo "HTTP status codes (count code):"
status_counts "$log"
hr
flag_brute_force "$log"

exit 0

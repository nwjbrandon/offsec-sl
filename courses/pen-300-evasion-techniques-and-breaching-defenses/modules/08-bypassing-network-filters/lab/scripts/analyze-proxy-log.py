#!/usr/bin/env python3
"""
Detection: analyse the Squid access log from the Module 08 lab.

Export the log first (it lives inside the proxy container):
    docker compose exec -T proxy cat /var/log/squid/access.log > access.log
    python3 scripts/analyze-proxy-log.py access.log

The log uses the lab 'labfmt' format:
    <ts> <clientip> <Ss/status> <bytes> <method> <url> host=<Host header>

It flags three things from content.md:
  1. ALLOWLIST VIOLATIONS - requests Squid denied (TCP_DENIED / 403): attempted egress to a
     non-sanctioned host (direct-to-C2 attempts show up here).
  2. DOMAIN FRONTING - the URL/CONNECT host differs from the inner Host header (plaintext case).
  3. BEACONING - repeated requests to one host at a near-constant interval.

Thresholds are deliberately lab-sized; a real deployment baselines them against production traffic.
"""
import statistics
import sys
from collections import defaultdict
from urllib.parse import urlparse

BEACON_MIN_HITS = 4          # need a few samples before interval regularity means anything
BEACON_MAX_CV = 0.25         # coefficient of variation below this == suspiciously regular


def parse(path):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 6:
                continue
            ts, client, code = parts[0], parts[1], parts[2]
            method, url = parts[4], parts[5]
            host_hdr = None
            for tok in parts[6:]:
                if tok.startswith("host="):
                    host_hdr = tok[5:]
            # Extract the routing host from the URL (CONNECT uses host:port, GET uses a full URL).
            if method == "CONNECT":
                route_host = url.rsplit(":", 1)[0]
            else:
                route_host = urlparse(url).hostname or url
            try:
                t = float(ts)
            except ValueError:
                t = None
            rows.append(dict(t=t, client=client, code=code, method=method,
                             url=url, route=route_host, host=host_hdr))
    return rows


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: analyze-proxy-log.py <access.log>")
    rows = parse(sys.argv[1])
    print(f"[i] parsed {len(rows)} proxy requests\n")

    denied = [r for r in rows if "DENIED" in r["code"] or r["code"].endswith("/403")]
    print(f"[1] ALLOWLIST VIOLATIONS (denied egress): {len(denied)}")
    for r in denied:
        print(f"    - {r['client']} {r['method']} {r['url']} ({r['code']})")

    fronting = [r for r in rows
                if r["host"] and r["host"] not in ("-", r["route"]) and r["method"] != "CONNECT"]
    print(f"\n[2] DOMAIN FRONTING (route host != inner Host header): {len(fronting)}")
    for r in fronting:
        print(f"    - {r['client']} routed to {r['route']} but Host: {r['host']}  <= FRONTED")

    print("\n[3] BEACONING (near-constant interval to one host):")
    by_host = defaultdict(list)
    for r in rows:
        if r["t"] is not None:
            by_host[r["route"]].append(r["t"])
    flagged = False
    for host, times in by_host.items():
        if len(times) < BEACON_MIN_HITS:
            continue
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0]
        if len(gaps) < 2:
            continue
        mean = statistics.mean(gaps)
        cv = (statistics.pstdev(gaps) / mean) if mean else 1.0
        if cv <= BEACON_MAX_CV:
            flagged = True
            print(f"    - {host}: {len(times)} hits, ~{mean:.1f}s apart (CV={cv:.2f}) <= BEACON")
    if not flagged:
        print("    (none; try `beacon` mode in beacon.py to generate one)")


if __name__ == "__main__":
    main()

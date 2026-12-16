#!/usr/bin/env python3
"""
Detection: find DNS tunnelling in the CoreDNS resolver log from the Module 08 lab.

Export the resolver's query log first (CoreDNS logs to stdout):
    docker compose logs --no-color resolver > dns.log
    python3 scripts/analyze-dns-log.py dns.log

The signal (content.md): a tunnel generates MANY unique, LONG, HIGH-ENTROPY subdomains concentrated
in ONE zone - nothing like the small set of low-entropy names normal browsing produces. This script
groups queries by registrable zone and flags zones whose leftmost labels look like a data channel:

  * unique leftmost-label count >= UNIQUE_MIN  (volume of distinct subdomains)
  * mean Shannon entropy of the leftmost label >= ENTROPY_MIN bits/char

Hex/base32 payload labels sit near 4 bits/char; human labels (www, mail, api) sit well below 3.
Baseline these thresholds against a normal capture before trusting them in production.
"""
import math
import re
import sys
from collections import defaultdict

UNIQUE_MIN = 5
ENTROPY_MIN = 2.5   # hex/base32 payload labels sit ~3-4 bits/char; human labels sit well below 2

# CoreDNS 'log' plugin default format: ... "<TYPE> <CLASS> <NAME> <PROTO> ..." ...
LINE = re.compile(r'"([A-Z0-9]+)\s+(?:IN|CH|ANY)\s+(\S+?)\.?\s+(?:udp|tcp)\b')


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = defaultdict(int)
    for ch in s:
        counts[ch] += 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def zone_of(name: str) -> str:
    labels = name.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: analyze-dns-log.py <dns.log>")

    per_zone = defaultdict(lambda: {"count": 0, "names": set(), "labels": set(),
                                    "types": defaultdict(int)})
    total = 0
    with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LINE.search(line)
            if not m:
                continue
            qtype, name = m.group(1), m.group(2).lower()
            total += 1
            z = per_zone[zone_of(name)]
            z["count"] += 1
            z["names"].add(name)
            z["labels"].add(name.split(".")[0])
            z["types"][qtype] += 1

    print(f"[i] parsed {total} DNS queries across {len(per_zone)} zone(s)\n")
    flagged = []
    for zone, z in sorted(per_zone.items(), key=lambda kv: -kv[1]["count"]):
        labels = list(z["labels"])
        mean_ent = sum(entropy(l) for l in labels) / len(labels) if labels else 0.0
        types = ",".join(f"{k}:{v}" for k, v in sorted(z["types"].items()))
        hit = len(z["labels"]) >= UNIQUE_MIN and mean_ent >= ENTROPY_MIN
        mark = "  <== TUNNEL SUSPECTED" if hit else ""
        print(f"  zone={zone:16s} queries={z['count']:4d} unique_subdomains={len(z['labels']):4d} "
              f"mean_label_entropy={mean_ent:4.2f} types=[{types}]{mark}")
        if hit:
            flagged.append(zone)

    print()
    if flagged:
        print(f"[!] {len(flagged)} zone(s) look like a DNS channel: {', '.join(flagged)}")
        print("    Detection rule: alert when a single zone exceeds a unique-subdomain volume")
        print("    threshold with mean leftmost-label entropy above a bound.")
    else:
        print("[+] no tunnelling signature; generate one with `beacon.py dns --count 30`")


if __name__ == "__main__":
    main()

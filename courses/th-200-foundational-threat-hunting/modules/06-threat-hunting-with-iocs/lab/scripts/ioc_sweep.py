#!/usr/bin/env python3
# TH-200 Module 06 - Threat Hunting with IoCs (capstone)
# A small, read-only IOC SWEEPER over the synthetic multi-source telemetry.
# Pure standard library. Nothing here connects to a network.
#   python3 -I ioc_sweep.py --iocs ../intel/iocs.csv --telemetry ../telemetry
#
# What it does, and why it is shaped this way:
#   * Reads an IOC list (type,value,...) exported from a threat-intel report.
#   * Sweeps EVERY telemetry record (endpoint + network) for each indicator,
#     using a match rule appropriate to the indicator TYPE:
#        sha256/md5        exact, case-insensitive
#        ipv4              exact token match on any address-shaped field value
#        domain            exact OR a subdomain of the value (tunnel labels)
#        url / filepath / regkey / mutex   case-insensitive substring
#                          (paths vary; a mutex is carried inside a command line)
#   * Prints each hit with the SOURCE FILE and the matched field, so you can
#     reconstruct the finding by hand rather than trust a verdict.
#   * Reports indicators with ZERO hits -- candidates for IOC decay, and a
#     reminder that "no hit" is not "not compromised".
#
# A hit is a LEAD, not a conviction. An IP or hash can collide with benign
# activity (see the EDR-cloud decoy in this dataset). Always enrich and pivot
# to the behaviour before you call it malicious. That pivot is the point of the
# capstone -- the sweeper gets you to the thread; you pull it.

import argparse
import csv
import json
import os
from collections import defaultdict

# which telemetry files to sweep (endpoint first, then network)
TELEMETRY = [
    "edr_process.json", "edr_file.json", "edr_registry.json",
    "edr_netconn.json", "net_conn.json", "net_dns.json", "net_ssl.json",
]


def load_jsonl(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def load_iocs(path):
    iocs = []
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            row = {k.strip(): (v or "").strip() for k, v in row.items()}
            if row.get("value"):
                iocs.append(row)
    return iocs


def field_strings(rec):
    """Yield (field_name, string_value) for every scalar string in a record."""
    for k, v in rec.items():
        if isinstance(v, str) and v:
            yield k, v


def match(ioc_type, value, field, cell):
    v = value.lower()
    c = cell.lower()
    if ioc_type in ("sha256", "md5"):
        return c == v
    if ioc_type == "ipv4":
        # exact match against an address-shaped field (token split for 'answers')
        return v in [tok.strip() for tok in c.replace(",", " ").split()]
    if ioc_type == "domain":
        return c == v or c.endswith("." + v)
    if ioc_type in ("url", "filepath", "regkey", "mutex"):
        return v in c
    return c == v


def sweep(iocs, telemetry_dir):
    data = {name: load_jsonl(os.path.join(telemetry_dir, name)) for name in TELEMETRY}
    hits_by_ioc = defaultdict(list)
    for ioc in iocs:
        t, val = ioc["type"], ioc["value"]
        for name, rows in data.items():
            for rec in rows:
                for field, cell in field_strings(rec):
                    if match(t, val, field, cell):
                        hits_by_ioc[(t, val)].append((name, field, rec))
                        break  # one hit per record is enough to flag it
    return hits_by_ioc, data


def main():
    ap = argparse.ArgumentParser(description="Sweep telemetry for a list of IOCs.")
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--iocs", default=os.path.join(here, "..", "intel", "iocs.csv"))
    ap.add_argument("--telemetry", default=os.path.join(here, "..", "telemetry"))
    ap.add_argument("--verbose", action="store_true",
                    help="print the full matched record for each hit")
    a = ap.parse_args()

    iocs = load_iocs(os.path.abspath(a.iocs))
    hits_by_ioc, data = sweep(iocs, os.path.abspath(a.telemetry))

    total_records = sum(len(v) for v in data.values())
    print("Swept %d IOC(s) across %d telemetry records in %d file(s).\n"
          % (len(iocs), total_records, len(data)))

    hit, miss = [], []
    for ioc in iocs:
        key = (ioc["type"], ioc["value"])
        (hit if hits_by_ioc.get(key) else miss).append(ioc)

    print("== HITS (leads to confirm, enrich, then pivot) ==")
    for ioc in hit:
        rows = hits_by_ioc[(ioc["type"], ioc["value"])]
        srcs = sorted({r[0] for r in rows})
        print("  [HIT] %-8s %-52s  %2d record(s)  in %s"
              % (ioc["type"], ioc["value"][:52], len(rows), ",".join(srcs)))
        note = ioc.get("note", "")
        if note:
            print("        note: %s" % note)
        if a.verbose:
            for name, field, rec in rows:
                print("        %-18s matched on '%s' -> %s"
                      % (name, field, json.dumps(rec)))
    if not hit:
        print("  (none)")

    print("\n== NO HITS (IOC decay candidates / out-of-scope) ==")
    for ioc in miss:
        print("  [MISS] %-8s %-52s  %s"
              % (ioc["type"], ioc["value"][:52], ioc.get("note", "")))
    if not miss:
        print("  (none)")

    print("\nReminder: a hit is a lead, not a verdict. Enrich every hit (who,")
    print("what process, is the dst known-good?) and REJECT false positives")
    print("before you escalate. 'No hit' never means 'not compromised' -- it")
    print("may just mean the adversary rotated the indicator. Pivot to TTPs.")


if __name__ == "__main__":
    main()

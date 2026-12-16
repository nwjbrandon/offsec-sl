#!/usr/bin/env python3
# SOC-200 Module 09 - Network Detections
# Read-only network detections over synthetic Zeek-style JSON logs.
# Pure standard library. Run with:  python3 -I hunt.py --logdir ../logs
#
# Implements five anomaly/behavioural detections a SOC analyst runs against
# NSM (Zeek) telemetry. Each prints the hits and the fields that fired so you
# can reconstruct the finding by hand, exactly as in the lab exercises.
#
# D1 scan        T1046  one source, many destinations/ports, mostly unanswered
# D2 bruteforce  T1110  one source, one service (22/3389/...), many fast tries
# D3 beacon      T1071  one src->dst:port, highly regular inter-arrival times
# D4 exfil       T1041  large outbound (orig_bytes) to an external host
# D5 dnstunnel   T1071.004 / T1572  one src, long/high-entropy labels, high volume

import argparse
import json
import math
import os
from collections import defaultdict

INTERNAL_PREFIX = "10.0.0."
SCAN_FAIL_STATES = {"S0", "REJ", "RSTO", "RSTR", "SH"}
SERVICE_PORTS = {21, 22, 23, 445, 3389, 5900}  # services worth brute-forcing


def is_internal(ip):
    return ip.startswith(INTERNAL_PREFIX)


def load(logdir, name):
    path = os.path.join(logdir, name)
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def entropy(s):
    if not s:
        return 0.0
    freq = defaultdict(int)
    for ch in s:
        freq[ch] += 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def stdev(xs):
    if len(xs) < 2:
        return 0.0
    m = sum(xs) / len(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def d1_scan(conn, min_dst=15, min_ports=6):
    by_src = defaultdict(lambda: {"dst": set(), "ports": set(),
                                  "fail": 0, "total": 0})
    for r in conn:
        s = by_src[r["id.orig_h"]]
        s["dst"].add(r["id.resp_h"])
        s["ports"].add(r["id.resp_p"])
        s["total"] += 1
        if r.get("conn_state") in SCAN_FAIL_STATES:
            s["fail"] += 1
    print("== D1 Scanning (T1046) ==")
    hit = 0
    for src, s in sorted(by_src.items()):
        if len(s["dst"]) >= min_dst or len(s["ports"]) >= min_ports:
            fail_ratio = s["fail"] / s["total"] if s["total"] else 0
            if fail_ratio < 0.5:
                continue  # mostly-answered = normal client, not a sweep
            hit += 1
            print("  [SCAN] %s -> %d hosts, %d ports, %d conns, %.0f%% unanswered"
                  % (src, len(s["dst"]), len(s["ports"]), s["total"],
                     fail_ratio * 100))
    if not hit:
        print("  (none)")
    return hit


def d2_bruteforce(conn, min_tries=12):
    by_tuple = defaultdict(list)
    for r in conn:
        if r["id.resp_p"] in SERVICE_PORTS:
            by_tuple[(r["id.orig_h"], r["id.resp_h"], r["id.resp_p"])].append(r)
    print("== D2 Brute force (T1110) ==")
    hit = 0
    for (src, dst, port), rows in sorted(by_tuple.items()):
        if len(rows) >= min_tries:
            durs = [x.get("duration", 0) for x in rows]
            hit += 1
            print("  [BRUTE] %s -> %s:%d  %d attempts, avg dur %.2fs (service flood)"
                  % (src, dst, port, len(rows), sum(durs) / len(durs)))
    if not hit:
        print("  (none)")
    return hit


def d3_beacon(conn, min_conns=8, max_cv=0.15):
    by_tuple = defaultdict(list)
    for r in conn:
        if not is_internal(r["id.resp_h"]):
            by_tuple[(r["id.orig_h"], r["id.resp_h"], r["id.resp_p"])].append(r)
    print("== D3 C2 beaconing (T1071) ==")
    hit = 0
    for (src, dst, port), rows in sorted(by_tuple.items()):
        if len(rows) < min_conns:
            continue
        rows.sort(key=lambda x: x["ts"])
        deltas = [rows[i]["ts"] - rows[i - 1]["ts"] for i in range(1, len(rows))]
        mean = sum(deltas) / len(deltas)
        if mean == 0:
            continue
        cv = stdev(deltas) / mean  # coefficient of variation; low = clockwork
        if cv <= max_cv:
            ob = [x.get("orig_bytes", 0) for x in rows]
            hit += 1
            print("  [BEACON] %s -> %s:%d  %d callbacks, interval ~%.0fs, "
                  "CV=%.3f, orig_bytes %d-%d"
                  % (src, dst, port, len(rows), mean, cv, min(ob), max(ob)))
    if not hit:
        print("  (none)")
    return hit


def d4_exfil(conn, min_bytes=50_000_000):
    print("== D4 Data exfiltration (T1041) ==")
    totals = defaultdict(int)
    hit = 0
    for r in conn:
        if not is_internal(r["id.resp_h"]):
            totals[(r["id.orig_h"], r["id.resp_h"])] += r.get("orig_bytes", 0)
            if r.get("orig_bytes", 0) >= min_bytes:
                hit += 1
                print("  [EXFIL] %s -> %s:%d  single conn orig_bytes=%d (%.0f MB)"
                      % (r["id.orig_h"], r["id.resp_h"], r["id.resp_p"],
                         r["orig_bytes"], r["orig_bytes"] / 1e6))
    for (src, dst), tot in sorted(totals.items()):
        if tot >= min_bytes:
            print("  [EXFIL-AGG] %s -> %s total orig_bytes=%d (%.0f MB)"
                  % (src, dst, tot, tot / 1e6))
    if not hit:
        print("  (none)")
    return hit


def d5_dnstunnel(dns, min_queries=15, min_avg_label=20):
    by_src_dom = defaultdict(list)
    for r in dns:
        q = r.get("query", "")
        labels = q.split(".")
        parent = ".".join(labels[-2:]) if len(labels) >= 2 else q
        by_src_dom[(r["id.orig_h"], parent)].append(r)
    print("== D5 DNS tunneling (T1071.004 / T1572) ==")
    hit = 0
    for (src, dom), rows in sorted(by_src_dom.items()):
        if len(rows) < min_queries:
            continue
        first_labels = [r["query"].split(".")[0] for r in rows]
        avg_len = sum(len(x) for x in first_labels) / len(first_labels)
        avg_ent = sum(entropy(x) for x in first_labels) / len(first_labels)
        txt = sum(1 for r in rows if r.get("qtype_name") == "TXT")
        if avg_len >= min_avg_label:
            hit += 1
            print("  [DNS-TUN] %s -> *.%s  %d queries, avg label %.0f chars, "
                  "avg entropy %.2f, %d TXT"
                  % (src, dom, len(rows), avg_len, avg_ent, txt))
    if not hit:
        print("  (none)")
    return hit


def main():
    ap = argparse.ArgumentParser(description="Network detections over Zeek logs.")
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--logdir", default=os.path.join(here, "..", "logs"))
    ap.add_argument("--only", help="run one: scan,brute,beacon,exfil,dns")
    a = ap.parse_args()
    logdir = os.path.abspath(a.logdir)
    conn = load(logdir, "conn.log")
    dns = load(logdir, "dns.log")

    runs = {
        "scan": lambda: d1_scan(conn), "brute": lambda: d2_bruteforce(conn),
        "beacon": lambda: d3_beacon(conn), "exfil": lambda: d4_exfil(conn),
        "dns": lambda: d5_dnstunnel(dns),
    }
    total = 0
    order = [a.only] if a.only else ["scan", "brute", "beacon", "exfil", "dns"]
    for k in order:
        if k not in runs:
            raise SystemExit("unknown detection: %s" % k)
        total += runs[k]()
    print("\n%d findings across %d conn / %d dns records."
          % (total, len(conn), len(dns)))


if __name__ == "__main__":
    main()

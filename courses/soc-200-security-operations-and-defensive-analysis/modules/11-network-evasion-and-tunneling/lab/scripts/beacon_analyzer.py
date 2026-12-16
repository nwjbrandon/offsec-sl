#!/usr/bin/env python3
"""
beacon_analyzer.py - SOC-200 Module 11. READ-ONLY beacon-interval analysis.

Reads a Zeek conn.log (TSV) and scores each (orig_h -> resp_h:resp_p) channel for
*beaconing*: a connection that repeats on a near-regular interval. The signal is
low jitter over many connections, not any single packet. Output columns:

  count   : number of connections on this channel
  mean_s  : mean inter-arrival time (seconds) between connections
  cv      : coefficient of variation (stdev/mean) of the intervals - the jitter
            measure. LOW cv over MANY connections == regular beacon.
  service : Zeek-detected service (ntp/dns/ssl/http...) - use it to whitelist
            legitimately-periodic traffic (NTP, update checks) before alerting.

Usage:  python3 -I beacon_analyzer.py ../logs/conn.log [--min-count N] [--max-cv F]
Nothing is modified; this only reads the log.
"""
import sys
import statistics


def read_zeek(path):
    fields, rows = [], []
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line.startswith("#") or not line:
                continue
            else:
                rows.append(dict(zip(fields, line.split("\t"))))
    return rows


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    opts = sys.argv[1:]
    path = args[0] if args else "../logs/conn.log"
    min_count = 6
    max_cv = 0.15
    if "--min-count" in opts:
        min_count = int(opts[opts.index("--min-count") + 1])
    if "--max-cv" in opts:
        max_cv = float(opts[opts.index("--max-cv") + 1])

    rows = read_zeek(path)
    chans = {}
    for r in rows:
        key = (r["id.orig_h"], r["id.resp_h"], r["id.resp_p"], r.get("service", "-"))
        chans.setdefault(key, []).append(float(r["ts"]))

    results = []
    for (o, d, p, svc), ts in chans.items():
        ts.sort()
        if len(ts) < min_count:
            continue
        deltas = [b - a for a, b in zip(ts, ts[1:])]
        if not deltas:
            continue
        mean = statistics.mean(deltas)
        sd = statistics.pstdev(deltas)
        cv = (sd / mean) if mean else 0.0
        results.append((len(ts), mean, cv, o, d, p, svc))

    results.sort(key=lambda x: x[2])  # lowest jitter first
    print(f"{'count':>5}  {'mean_s':>8}  {'cv':>6}  {'orig':<13} {'resp':<15} {'port':>5}  service  verdict")
    print("-" * 86)
    for count, mean, cv, o, d, p, svc in results:
        regular = cv <= max_cv
        verdict = "BEACON?" if regular else "irregular"
        if regular and svc in ("ntp", "dns"):
            verdict = "periodic-but-known(" + svc + ")"
        print(f"{count:>5}  {mean:>8.1f}  {cv:>6.3f}  {o:<13} {d:<15} {p:>5}  {svc:<7}  {verdict}")

    print("\nHeuristic: low cv (<= %.2f) over >= %d connections == candidate beacon." % (max_cv, min_count))
    print("Then triage: is the destination/service legitimately periodic (NTP, updates)?")
    print("Is the data volume tiny and symmetric? Is the SNI/JA3/UA anomalous? (see ssl.log/http.log)")


if __name__ == "__main__":
    main()

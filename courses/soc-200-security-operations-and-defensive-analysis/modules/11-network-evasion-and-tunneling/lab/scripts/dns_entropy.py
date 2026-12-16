#!/usr/bin/env python3
"""
dns_entropy.py - SOC-200 Module 11. READ-ONLY DNS tunneling analysis.

Reads a Zeek dns.log (TSV) and scores each parent (registered) domain for the
DNS-tunneling shape: many queries, highly random sub-domain labels, and
data-bearing record types (TXT/NULL/CNAME). Volume alone flags CDNs; entropy
alone flags one weird name; together they flag a channel. Output columns:

  queries   : total queries seen for this parent domain
  uniq_sub  : number of distinct left-most labels (tunnels mint a new one each query)
  avg_ent   : mean Shannon entropy (bits/char) of the left-most label
  avg_len   : mean length of the left-most label
  qtypes    : record types seen (TXT/NULL/CNAME-heavy == data channel)

Usage:  python3 -I dns_entropy.py ../logs/dns.log [--min-queries N] [--min-entropy F]
Nothing is modified; this only reads the log.
"""
import sys
import math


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


def shannon(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def parent(domain):
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def leftlabel(domain):
    parts = domain.split(".")
    return parts[0] if parts else domain


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    opts = sys.argv[1:]
    path = args[0] if args else "../logs/dns.log"
    min_queries = 15
    min_entropy = 3.5
    if "--min-queries" in opts:
        min_queries = int(opts[opts.index("--min-queries") + 1])
    if "--min-entropy" in opts:
        min_entropy = float(opts[opts.index("--min-entropy") + 1])

    rows = read_zeek(path)
    agg = {}
    for r in rows:
        q = r["query"]
        par = parent(q)
        d = agg.setdefault(par, {"n": 0, "subs": set(), "ent": [], "len": [], "qt": {}})
        lab = leftlabel(q)
        d["n"] += 1
        d["subs"].add(lab)
        d["ent"].append(shannon(lab))
        d["len"].append(len(lab))
        qt = r.get("qtype_name", "?")
        d["qt"][qt] = d["qt"].get(qt, 0) + 1

    results = []
    for par, d in agg.items():
        avg_ent = sum(d["ent"]) / len(d["ent"])
        avg_len = sum(d["len"]) / len(d["len"])
        results.append((d["n"], len(d["subs"]), avg_ent, avg_len, d["qt"], par))

    results.sort(key=lambda x: (x[2], x[0]), reverse=True)
    print(f"{'queries':>7}  {'uniq_sub':>8}  {'avg_ent':>7}  {'avg_len':>7}  {'parent':<24} qtypes / verdict")
    print("-" * 92)
    for n, uniq, ent, ln, qt, par in results:
        data_rec = any(qt.get(t, 0) for t in ("TXT", "NULL", "CNAME"))
        flag = (n >= min_queries and ent >= min_entropy) or (n >= min_queries and data_rec and ent >= 3.0)
        verdict = "TUNNEL?" if flag else ("high-volume(benign?)" if n >= min_queries else "ok")
        qts = ",".join(f"{k}:{v}" for k, v in qt.items())
        print(f"{n:>7}  {uniq:>8}  {ent:>7.2f}  {ln:>7.1f}  {par:<24} {qts}  {verdict}")

    print(f"\nHeuristic: queries >= {min_queries} AND avg_ent >= {min_entropy} == candidate tunnel.")
    print("TXT/NULL/CNAME-heavy parents with near-unique random labels are the strongest signal.")
    print("A high-volume, LOW-entropy parent (e.g. imgNNN.cdn) is usually a CDN - whitelist it.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# TH-200 Module 04 - Hunting with Network Data
# Read-only HUNTING helpers over synthetic Zeek-style JSON logs.
# Pure standard library. Run with:  python3 -I hunt.py --logdir ../logs
#
# These are not "detections that already fired" -- they are the analytic
# PRIMITIVES a threat hunter runs by hand to TEST a hypothesis against network
# telemetry. Each prints the hits and the exact fields behind them so you can
# reconstruct the finding yourself, then decide benign vs. malicious.
#
#   beacon   periodicity / jitter analysis on inter-arrival deltas  (T1071.001)
#   dns      label length + Shannon entropy + volume + NXDOMAIN rate (T1071.004/T1572)
#   exfil    outbound orig_bytes by (src,external-dst), direction-aware (T1041)
#   rare     long-tail / least-frequency external destinations        (T1071/T1041)
#   eastwest NEW internal->internal pairs vs. a learned baseline       (lateral movement)
#   ja3      stack-count TLS client fingerprints (rare JA3 surfaces)   (T1071)
#   x509     self-signed / short-validity certs joined to ssl.log      (C2 infra)
#
# Nothing here connects to a network; it only reads local files.

import argparse
import json
import math
import os
from collections import defaultdict

INTERNAL_PREFIX = "10.10."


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


def parent_domain(q):
    labels = q.split(".")
    # keep last two labels as the registered-ish parent (works for *.example)
    return ".".join(labels[-2:]) if len(labels) >= 2 else q


# --------------------------------------------------------------------- beacon
def hunt_beacon(conn, min_conns=8, max_cv=0.25):
    by_tuple = defaultdict(list)
    for r in conn:
        if not is_internal(r["id.resp_h"]):
            by_tuple[(r["id.orig_h"], r["id.resp_h"], r["id.resp_p"])].append(r)
    print("== BEACON: periodicity / jitter (T1071.001) ==")
    hits = 0
    for (src, dst, port), rows in sorted(by_tuple.items()):
        if len(rows) < min_conns:
            continue
        rows.sort(key=lambda x: x["ts"])
        deltas = [rows[i]["ts"] - rows[i - 1]["ts"] for i in range(1, len(rows))]
        mean = sum(deltas) / len(deltas)
        if mean == 0:
            continue
        cv = stdev(deltas) / mean           # coefficient of variation; low=regular
        ob = [x.get("orig_bytes", 0) for x in rows]
        flag = "<-- CANDIDATE" if cv <= max_cv else ""
        print("  %-15s -> %-15s:%-5d  n=%2d  interval~%5.0fs  CV=%.3f  "
              "orig_bytes %d-%d %s"
              % (src, dst, port, len(rows), mean, cv, min(ob), max(ob), flag))
        if cv <= max_cv:
            hits += 1
    if not hits:
        print("  (no low-jitter series)")
    print("  note: low CV == regular. Corroborate with rare JA3 + rare dst +")
    print("        self-signed cert before calling it C2 (see ja3/rare/x509).")
    return hits


# ------------------------------------------------------------------------ dns
def hunt_dns(dns, min_queries=10, min_avg_label=18):
    by_src_dom = defaultdict(list)
    nx_by_src = defaultdict(lambda: {"nx": 0, "total": 0})
    for r in dns:
        q = r.get("query", "")
        by_src_dom[(r["id.orig_h"], parent_domain(q))].append(r)
        s = nx_by_src[r["id.orig_h"]]
        s["total"] += 1
        if r.get("rcode_name") == "NXDOMAIN":
            s["nx"] += 1
    print("== DNS: entropy / volume / NXDOMAIN (T1071.004 / T1572) ==")
    hits = 0
    for (src, dom), rows in sorted(by_src_dom.items()):
        first = [r["query"].split(".")[0] for r in rows]
        avg_len = sum(len(x) for x in first) / len(first)
        avg_ent = sum(entropy(x) for x in first) / len(first)
        txt = sum(1 for r in rows if r.get("qtype_name") in ("TXT", "CNAME"))
        if len(rows) >= min_queries and avg_len >= min_avg_label and avg_ent >= 3.0:
            hits += 1
            print("  [TUNNEL?] %-15s -> *.%-26s n=%2d  avg_label=%4.1f  "
                  "entropy=%.2f  TXT/CNAME=%d"
                  % (src, dom, len(rows), avg_len, avg_ent, txt))
    print("  -- NXDOMAIN rate per source (DGA / failed callbacks) --")
    for src, s in sorted(nx_by_src.items()):
        if s["nx"] >= 5:
            print("  [NXDOMAIN] %-15s  %d/%d queries NXDOMAIN (%.0f%%)"
                  % (src, s["nx"], s["total"], 100 * s["nx"] / s["total"]))
            hits += 1
    if not hits:
        print("  (no high entropy+volume domain, no NXDOMAIN burst)")
    return hits


# ---------------------------------------------------------------------- exfil
def hunt_exfil(conn, min_bytes=100_000_000):
    print("== EXFIL: outbound volume + direction (T1041) ==")
    totals = defaultdict(int)
    for r in conn:
        if not is_internal(r["id.resp_h"]):
            totals[(r["id.orig_h"], r["id.resp_h"])] += r.get("orig_bytes", 0)
    hits = 0
    for (src, dst), tot in sorted(totals.items(), key=lambda kv: -kv[1]):
        if tot >= min_bytes:
            hits += 1
            print("  [UPLOAD] %-15s -> %-15s  orig_bytes=%d (%.0f MB) outbound"
                  % (src, dst, tot, tot / 1e6))
    if not hits:
        print("  (no large outbound transfer)")
    print("  note: orig_bytes is what the SOURCE sent. Big orig_bytes outbound")
    print("        = upload. Cross-check the dst against 'rare' -- an approved")
    print("        backup target is frequent/known; a one-off dst is the tell.")
    return hits


# ----------------------------------------------------------------------- rare
def hunt_rare(conn, ssl, max_srcs=1):
    # Long-tail: external destinations contacted by very few internal sources.
    srcs_by_dst = defaultdict(set)
    sni_by_dst = {}
    for r in conn:
        if not is_internal(r["id.resp_h"]):
            srcs_by_dst[r["id.resp_h"]].add(r["id.orig_h"])
    for r in ssl:
        sni_by_dst.setdefault(r["id.resp_h"], r.get("server_name", "-"))
    print("== RARE external destinations: least-frequency / long-tail ==")
    hits = 0
    for dst, srcs in sorted(srcs_by_dst.items(), key=lambda kv: len(kv[1])):
        if len(srcs) <= max_srcs:
            hits += 1
            print("  [RARE] %-15s  talked to by %d host(s): %s   sni=%s"
                  % (dst, len(srcs), ",".join(sorted(srcs)),
                     sni_by_dst.get(dst, "-")))
    if not hits:
        print("  (no long-tail destinations)")
    print("  note: common dsts (many sources) are usually business as usual;")
    print("        the long tail is where C2 and exfil infrastructure hides.")
    return hits


# -------------------------------------------------------------------- eastwest
def hunt_eastwest(conn, learn_frac=0.6):
    # Split the day: learn internal->internal pairs from the FIRST learn_frac of
    # time, then flag NEW pairs appearing later (crude baseline deviation).
    internal = [r for r in conn
                if is_internal(r["id.orig_h"]) and is_internal(r["id.resp_h"])]
    if not internal:
        print("== EAST-WEST: new internal pairs (lateral movement) ==\n  (none)")
        return 0
    internal.sort(key=lambda r: r["ts"])
    t0 = internal[0]["ts"]
    t1 = internal[-1]["ts"]
    cutoff = t0 + (t1 - t0) * learn_frac
    baseline = set()
    for r in internal:
        if r["ts"] <= cutoff:
            baseline.add((r["id.orig_h"], r["id.resp_h"], r["id.resp_p"]))
    print("== EAST-WEST: new internal pairs (lateral movement) ==")
    print("  baseline learned from first %.0f%% of the window: %d pair(s)"
          % (learn_frac * 100, len(baseline)))
    seen = set()
    hits = 0
    for r in internal:
        if r["ts"] <= cutoff:
            continue
        key = (r["id.orig_h"], r["id.resp_h"], r["id.resp_p"])
        if key not in baseline and key not in seen:
            seen.add(key)
            hits += 1
            print("  [NEW PAIR] %-15s -> %-15s:%-5d  service=%s  conn_state=%s"
                  % (key[0], key[1], key[2], r.get("service", "-"),
                     r.get("conn_state", "-")))
    if not hits:
        print("  (no new internal pairs after baseline)")
    print("  note: a finance workstation suddenly speaking SMB/WinRM/RDP to a")
    print("        server it never touched before is classic lateral movement.")
    return hits


# ------------------------------------------------------------------------ ja3
def hunt_ja3(ssl):
    count = defaultdict(int)
    hosts = defaultdict(set)
    snis = defaultdict(set)
    for r in ssl:
        j = r.get("ja3", "-")
        count[j] += 1
        hosts[j].add(r["id.orig_h"])
        snis[j].add(r.get("server_name", "-"))
    print("== JA3 stack-count: rare client fingerprints surface ==")
    hits = 0
    for j, n in sorted(count.items(), key=lambda kv: kv[1]):
        rare = "<-- RARE" if len(hosts[j]) <= 1 and n <= 25 else ""
        print("  ja3=%s  conns=%2d  hosts=%d  snis=%s %s"
              % (j, n, len(hosts[j]), ",".join(sorted(snis[j]))[:48], rare))
        if rare:
            hits += 1
    print("  note: JA3 stacking finds the odd-one-out client. Honest caveat --")
    print("        TLS1.3 GREASE / ECH and modern stacks weaken JA3; treat it as")
    print("        corroboration, not proof.")
    return hits


# ----------------------------------------------------------------------- x509
def hunt_x509(ssl, x509):
    cert_by_fuid = {c["fuid"]: c for c in x509}
    # collapse ssl records to the UNIQUE certs they used, keeping session counts
    sessions = defaultdict(lambda: {"n": 0, "dsts": set(), "snis": set()})
    for r in ssl:
        for fu in r.get("cert_chain_fuids", []):
            s = sessions[fu]
            s["n"] += 1
            s["dsts"].add(r["id.resp_h"])
            s["snis"].add(r.get("server_name", "-"))
    print("== x509: self-signed / short-validity certs (C2 infra) ==")
    DAY = 86400
    hits = 0
    for fu, s in sorted(sessions.items()):
        c = cert_by_fuid.get(fu)
        if not c:
            continue
        validity_days = (c["certificate.not_valid_after"]
                         - c["certificate.not_valid_before"]) / DAY
        selfsigned = c.get("self_signed")
        short = validity_days <= 45
        if selfsigned or short:
            hits += 1
            print("  [SUSP CERT] used in %d session(s) to %s  sni=%s"
                  % (s["n"], ",".join(sorted(s["dsts"])), ",".join(sorted(s["snis"]))))
            print("     subject=%s" % c["certificate.subject"])
            print("     issuer =%s  self_signed=%s  validity=%.0fd"
                  % (c["certificate.issuer"], selfsigned, validity_days))
    if not hits:
        print("  (no self-signed or short-lived certs)")
    print("  note: a public-CA cert whose SAN matches the SNI is normal; a")
    print("        self-signed cert with a hostname CN on an external IP is not.")
    return hits


HUNTS = {
    "beacon": lambda L: hunt_beacon(L["conn"]),
    "dns": lambda L: hunt_dns(L["dns"]),
    "exfil": lambda L: hunt_exfil(L["conn"]),
    "rare": lambda L: hunt_rare(L["conn"], L["ssl"]),
    "eastwest": lambda L: hunt_eastwest(L["conn"]),
    "ja3": lambda L: hunt_ja3(L["ssl"]),
    "x509": lambda L: hunt_x509(L["ssl"], L["x509"]),
}


def main():
    ap = argparse.ArgumentParser(description="Network threat-hunting primitives.")
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--logdir", default=os.path.join(here, "..", "logs"))
    ap.add_argument("--only", help="one of: " + ",".join(HUNTS))
    a = ap.parse_args()
    logdir = os.path.abspath(a.logdir)
    L = {name.split(".")[0]: load(logdir, name)
         for name in ("conn.log", "dns.log", "http.log", "ssl.log", "x509.log")}

    order = [a.only] if a.only else ["beacon", "dns", "exfil", "rare",
                                     "eastwest", "ja3", "x509"]
    total = 0
    for k in order:
        if k not in HUNTS:
            raise SystemExit("unknown hunt: %s" % k)
        total += HUNTS[k](L)
        print()
    print("%d candidate(s) across %d conn / %d dns / %d ssl / %d x509 records."
          % (total, len(L["conn"]), len(L["dns"]), len(L["ssl"]), len(L["x509"])))


if __name__ == "__main__":
    main()

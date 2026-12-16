#!/usr/bin/env python3
# SOC-200 Module 09 - Network Detections
# Deterministic generator for small, synthetic Zeek-style JSON logs and a
# synthetic Suricata EVE alert file. Original material generated for this course.
#
# All addresses are documentation ranges only:
#   internal  10.0.0.0/24            (RFC 1918)
#   external  203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24   (RFC 5737)
#   domains   *.example / *.test     (RFC 6761 / reserved)
# No real capture or third-party data is used. Run with:  python3 -I generate_logs.py
#
# Baseline benign traffic plus five planted, attack-SHAPED-but-harmless scenarios:
#   10.0.0.50  horizontal network + port scan        (T1046)
#   10.0.0.55  SSH brute force against 10.0.0.10:22   (T1110-adjacent, seen on the wire)
#   10.0.0.60  HTTPS C2 beacon to 203.0.113.45:443    (T1071.001)
#   10.0.0.65  bulk data exfiltration to 198.51.100.20:443 (T1041)
#   10.0.0.70  DNS tunneling via resolver 10.0.0.10   (T1071.004 / T1572)

import argparse
import json
import os

BASE = 1762160000  # fixed epoch so output is byte-for-byte reproducible
RESOLVER = "10.0.0.10"


def uid(n):
    return "C" + format(n, "013d")


class Gen:
    def __init__(self):
        self.conn = []
        self.dns = []
        self.http = []
        self.ssl = []
        self._u = 0

    def nu(self):
        self._u += 1
        return uid(self._u)

    def c(self, ts, oh, op, rh, rp, proto, service, dur, ob, rb, state,
          op_="orig", opk=1, rpk=1):
        self.conn.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.orig_p": op, "id.resp_h": rh, "id.resp_p": rp,
            "proto": proto, "service": service, "duration": round(dur, 3),
            "orig_bytes": ob, "resp_bytes": rb, "conn_state": state,
            "orig_pkts": opk, "resp_pkts": rpk,
        })

    def d(self, ts, oh, query, qtype, rcode, answers):
        self.dns.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.resp_h": RESOLVER,
            "query": query, "qtype_name": qtype, "rcode_name": rcode,
            "answers": answers,
        })

    def h(self, ts, oh, rh, rp, method, host, urihost_uri, ua, rbl, rsbl, status):
        self.http.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.resp_h": rh, "id.resp_p": rp,
            "method": method, "host": host, "uri": urihost_uri,
            "user_agent": ua, "request_body_len": rbl,
            "response_body_len": rsbl, "status_code": status,
        })

    def s(self, ts, oh, rh, rp, sni, version, ja3, established):
        self.ssl.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.resp_h": rh, "id.resp_p": rp,
            "server_name": sni, "version": version, "ja3": ja3,
            "established": established,
        })


def build():
    g = Gen()

    # ---- Benign baseline: normal browsing from three workstations ----------
    sites = [
        ("portal.corp.example", "203.0.113.10"),
        ("updates.corp.example", "203.0.113.11"),
        ("mail.corp.example", "203.0.113.12"),
        ("cdn.vendor.example", "198.51.100.30"),
    ]
    CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/129.0 Safari/537.36")
    JA3_BROWSER = "a0e9f5d64349fb13191bc781f81f42e1"
    workstations = ["10.0.0.50", "10.0.0.55", "10.0.0.60", "10.0.0.65", "10.0.0.70"]

    t = 20.0
    for i, ws in enumerate(workstations):
        for j, (host, ip) in enumerate(sites):
            # benign DNS A lookup then an HTTPS session, varied timing + bytes
            g.d(t, ws, host, "A", "NOERROR", ip)
            t += 3.0
            g.s(t, ws, ip, 443, host, "TLSv13", JA3_BROWSER, "T")
            g.c(t, ws, 40000 + i * 10 + j, ip, 443, "tcp", "ssl",
                12.0 + j * 7.3, 1800 + j * 400, 45000 + j * 9000, "SF",
                opk=14 + j, rpk=40 + j)
            t += 11.0
        # a benign cleartext HTTP GET to the update portal
        g.h(t, ws, "203.0.113.11", 80, "GET", "updates.corp.example",
            "/packages/index.json", CHROME, 0, 5120, 200)
        g.c(t, ws, 41000 + i, "203.0.113.11", 80, "tcp", "http",
            1.2, 420, 5120, "SF", opk=6, rpk=8)
        t += 30.0

    # ---- Scenario 1: 10.0.0.50 horizontal + port scan (T1046) --------------
    # Sweeps many internal hosts across a fixed port list; mostly S0/REJ, ~0 dur.
    scan_src = "10.0.0.50"
    ports = [22, 80, 135, 139, 443, 445, 3389]
    ts = 600.0
    for host_octet in range(11, 41):  # 30 internal hosts .11-.40
        dst = "10.0.0.%d" % host_octet
        for p in ports:
            # a couple of hosts actually answer on 445/80 (SF), rest refuse/drop
            if host_octet in (10, 15, 20) and p in (80, 445):
                g.c(ts, scan_src, 50000, dst, p, "tcp", "-", 0.03, 0, 0, "RSTO",
                    opk=2, rpk=1)
            elif p in (80, 445):
                g.c(ts, scan_src, 50000, dst, p, "tcp", "-", 0.0, 0, 0, "REJ",
                    opk=1, rpk=1)
            else:
                g.c(ts, scan_src, 50000, dst, p, "tcp", "-", 0.0, 0, 0, "S0",
                    opk=1, rpk=0)
            ts += 0.05

    # ---- Scenario 2: 10.0.0.55 SSH brute force vs 10.0.0.10:22 --------------
    bf_src = "10.0.0.55"
    ts = 1200.0
    for i in range(28):  # 28 rapid short-lived SSH sessions
        # most fail fast (RSTO), a cluster of tiny resp_bytes = auth attempts
        g.c(ts, bf_src, 52000 + i, RESOLVER, 22, "tcp", "ssh", 0.4,
            1200, 1400, "RSTO", opk=10, rpk=9)
        ts += 1.3

    # ---- Scenario 3: 10.0.0.60 HTTPS C2 beacon to 203.0.113.45:443 ---------
    beacon_src = "10.0.0.60"
    beacon_ip = "203.0.113.45"
    JA3_C2 = "51c64c77e60f3980eea90869b68c58a8"
    ts = 1800.0
    interval = 60.0           # very regular 60s callback
    jitter = [0, 1, -1, 0, 2, -1, 1, 0, -2, 1, 0, 1, -1, 0, 1,
              0, -1, 1, 0, -1, 1, 0, 1, -1]  # tiny deterministic jitter
    g.d(ts - 5, beacon_src, "sync.cdn-telemetry.example", "A", "NOERROR", beacon_ip)
    for i in range(24):
        bt = ts + i * interval + jitter[i]
        g.s(bt, beacon_src, beacon_ip, 443, "sync.cdn-telemetry.example",
            "TLSv12", JA3_C2, "T")
        # near-identical small request / small response each time
        g.c(bt, beacon_src, 53000 + i, beacon_ip, 443, "tcp", "ssl",
            0.9, 512, 640, "SF", opk=7, rpk=7)

    # ---- Scenario 4: 10.0.0.65 bulk exfil to 198.51.100.20:443 (T1041) -----
    exfil_src = "10.0.0.65"
    exfil_ip = "198.51.100.20"
    ts = 4000.0
    g.d(ts - 10, exfil_src, "backup-sync.storage-blob.example", "A", "NOERROR", exfil_ip)
    g.s(ts, exfil_src, exfil_ip, 443, "backup-sync.storage-blob.example",
        "TLSv13", "e7d705a3286e19ea42f587b344ee6865", "T")
    # one long-lived session with a huge ORIGINATOR byte count (upload)
    g.c(ts, exfil_src, 54000, exfil_ip, 443, "tcp", "ssl",
        842.0, 512_000_000, 180_000, "SF", opk=360000, rpk=2400)
    # a couple of smaller follow-on uploads
    g.c(ts + 900, exfil_src, 54001, exfil_ip, 443, "tcp", "ssl",
        210.0, 96_000_000, 40_000, "SF", opk=68000, rpk=600)

    # ---- Scenario 5: 10.0.0.70 DNS tunneling via resolver (T1071.004) ------
    tun_src = "10.0.0.70"
    ts = 5000.0
    # many TXT queries, long high-entropy labels, one parent domain
    chunks = [
        "mfzxk3tdn5sgk3tpobyhgorpf5", "nvxw4ztpozsxe3tporsxg5banf",
        "pfxgi2lom5xw6ztpn5xwmztsmv", "qzxw24dpn5zxiylunfxw4ir2mz",
        "rvxg63dbnruwm3dpn5xg64tfor", "sfzxk4tjorsxg5bamnxw2ir2nf",
        "tnxw4zdpoqqgs3tfor2gk3tun5", "ufzxe2lon5zxix3bnr2gq2lom4",
        "vrxgs3tforsw2ir2nfzgwzlom5", "wnxw63dbnzsxg5banruw4ir2nf",
        "x5zxk3tpobzgc3jan5uw4zdbmv", "y2xw24dpn5zgc3tforuw2ir2nz",
        "z3xgi2lomruw4zdbnrzgk3tpn5", "a4zxe3tporuwg2lofzxg63dbnf",
        "b5xw4ztponzxiylunfxg64tfmv", "c6zxk4tjorsxg5bamnxw2ir2nf",
        "d7xw63dbnruwm3dpn5xg64tfor", "e8fzxe2lon5zxix3bnr2gq2lom",
        "f9xgs3tforsw2ir2nfzgwzlom5", "g0xw63dbnzsxg5banruw4ir2nf",
        "h1zxk3tpobzgc3jan5uw4zdbmv", "i2xw24dpn5zgc3tforuw2ir2nz",
        "j3xgi2lomruw4zdbnrzgk3tpn5", "k4zxe3tporuwg2lofzxg63dbnf",
        "l5xw4ztponzxiylunfxg64tfmv", "m6zxk4tjorsxg5bamnxw2ir2nf",
    ]
    for i, ch in enumerate(chunks):
        q = "%s.%02d.t.exfil-c2.example" % (ch, i)
        g.d(ts + i * 1.5, tun_src, q, "TXT", "NOERROR", "v=1;%s" % ch[:12])
    # a few benign TXT lookups elsewhere (SPF) so TXT alone is not the signal
    g.d(ts + 2, "10.0.0.55", "portal.corp.example", "TXT", "NOERROR",
        "v=spf1 include:_spf.corp.example ~all")

    return g


def write_jsonl(path, rows):
    rows = sorted(rows, key=lambda r: r["ts"])
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return len(rows)


def write_eve(path, g):
    # Synthetic Suricata EVE alerts for the planted scenarios (so Path A has
    # something to triage without running Suricata). Fields mirror eve.json.
    def ev(ts, src, sp, dst, dp, proto, sid, sig, cat, sev):
        return {
            "timestamp": "2026-11-03T%02d:%02d:00.000000+0000" % (
                9 + int(ts // 3600), int((ts % 3600) // 60)),
            "event_type": "alert", "src_ip": src, "src_port": sp,
            "dest_ip": dst, "dest_port": dp, "proto": proto,
            "alert": {"signature_id": sid, "signature": sig,
                      "category": cat, "severity": sev},
        }
    alerts = [
        ev(600, "10.0.0.50", 50000, "10.0.0.25", 3389, "TCP", 9000001,
           "LOCAL SCAN Horizontal TCP scan (many hosts, low data)",
           "Attempted Information Leak", 2),
        ev(1200, "10.0.0.55", 52005, RESOLVER, 22, "TCP", 9000002,
           "LOCAL BRUTE Possible SSH brute force (connection flood)",
           "Attempted Administrator Privilege Gain", 1),
        ev(1800, "10.0.0.60", 53000, "203.0.113.45", 443, "TCP", 9000003,
           "LOCAL C2 Possible beaconing to external host (regular interval)",
           "A Network Trojan was Detected", 1),
        ev(4000, "10.0.0.65", 54000, "198.51.100.20", 443, "TCP", 9000004,
           "LOCAL EXFIL Large outbound transfer to external host",
           "Potential Corporate Privacy Violation", 1),
        ev(5000, "10.0.0.70", 40500, RESOLVER, 53, "UDP", 9000005,
           "LOCAL DNS Possible DNS tunneling (long label, high query volume)",
           "Potentially Bad Traffic", 1),
    ]
    with open(path, "w") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")
    return len(alerts)


def main():
    ap = argparse.ArgumentParser(description="Generate synthetic Zeek/Suricata logs.")
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--logdir", default=os.path.join(here, "..", "logs"))
    ap.add_argument("--suridir", default=os.path.join(here, "..", "suricata"))
    a = ap.parse_args()
    logdir = os.path.abspath(a.logdir)
    suridir = os.path.abspath(a.suridir)
    os.makedirs(logdir, exist_ok=True)
    os.makedirs(suridir, exist_ok=True)

    g = build()
    n = {}
    n["conn.log"] = write_jsonl(os.path.join(logdir, "conn.log"), g.conn)
    n["dns.log"] = write_jsonl(os.path.join(logdir, "dns.log"), g.dns)
    n["http.log"] = write_jsonl(os.path.join(logdir, "http.log"), g.http)
    n["ssl.log"] = write_jsonl(os.path.join(logdir, "ssl.log"), g.ssl)
    n["eve.sample.json"] = write_eve(os.path.join(suridir, "eve.sample.json"), g)
    for k, v in n.items():
        print("wrote %-18s %4d records" % (k, v))


if __name__ == "__main__":
    main()

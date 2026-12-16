#!/usr/bin/env python3
# TH-200 Module 04 - Hunting with Network Data
# Deterministic generator for small, synthetic Zeek-style JSON logs describing
# ONE coherent intrusion campaign buried in ordinary enterprise noise.
# Original material generated for this course. Run with:
#     python3 -I gen_telemetry.py
#
# Addressing is documentation-only and routes nowhere:
#   internal  10.10.0.0/16            (RFC 1918)   core 10.10.10/ ws 10.10.20/ srv 10.10.30
#   external  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24   (RFC 5737)
#   domains   *.example               (RFC 6761 / reserved)
# No real capture, PCAP, or third-party data is used anywhere.
#
# The campaign (one actor, one week of dwell, shown as one busy day):
#   patient zero  10.10.20.52 (FIN-WS-07)
#     * HTTPS C2 beacon  -> 192.0.2.77:443    ~300s interval, 10% jitter, self-signed cert, rare JA3
#     * DNS tunnel       -> 10.10.10.5 -> *.sync.updates-cache.example (TXT/CNAME, long labels)
#     * DGA NXDOMAIN burst (failed resolver callbacks)
#     * lateral movement -> 10.10.30.20:445/5985 and 10.10.10.10:445 (NEW east-west pairs)
#   file server   10.10.30.20 (FS-01), pivoted to
#     * bulk exfil       -> 198.51.100.50:443  ~1.8 GB outbound, RARE external destination
# Benign look-alikes are planted on purpose so each hunt must reject a false positive:
#   * a legit EDR telemetry beacon to 203.0.113.10 (periodic, but COMMON dst + valid CA cert)
#   * a nightly backup upload to 203.0.113.60 (large, but APPROVED/known dst)
#   * high-volume benign DNS (A records, short low-entropy labels) and SPF TXT lookups
#   * normal browsing + internal file-share baseline from many hosts

import argparse
import json
import math
import os

BASE = 1764579600  # fixed epoch -> byte-for-byte reproducible output
RESOLVER = "10.10.10.5"

# ---- fixed identifiers (placeholders, not real fingerprints) ----------------
JA3_BROWSER = "b32309a26951912be7dba376398abc3b"   # common Chrome/Edge-ish
JA3_EDR = "a0e9f5d64349fb13191bc781f81f42e1"       # common managed-agent client
JA3_C2 = "e7d705a3286e19ea42f587b344ee6865"        # rare: only the implant uses it
JA3_EXFIL = "72a589da586844d7f0818ce684948eea"     # the exfil client (curl-like)
JA3S_STD = "ec74a5c51106f0419184d0dd08fb05bc"

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")

# high-entropy base32-ish payload chunks for the DNS tunnel (fixed, not random)
TUNNEL_CHUNKS = [
    "mfzxk3tdn5sgk3tpobyhgorpf5a2", "nvxw4ztpozsxe3tporsxg5banf7c",
    "pfxgi2lom5xw6ztpn5xwmztsmv3d", "qzxw24dpn5zxiylunfxw4ir2mz8e",
    "rvxg63dbnruwm3dpn5xg64tforb4", "sfzxk4tjorsxg5bamnxw2ir2nf6a",
    "tnxw4zdpoqqgs3tfor2gk3tun5c9", "ufzxe2lon5zxix3bnr2gq2lom4d2",
    "vrxgs3tforsw2ir2nfzgwzlom5e7", "wnxw63dbnzsxg5banruw4ir2nf3b",
    "x5zxk3tpobzgc3jan5uw4zdbmv8f", "y2xw24dpn5zgc3tforuw2ir2nz6c",
    "z3xgi2lomruw4zdbnrzgk3tpn5a1", "a4zxe3tporuwg2lofzxg63dbnf9d",
    "b5xw4ztponzxiylunfxg64tfmv2e", "c6zxk4tjorsxg5bamnxw2ir2nf7b",
    "d7xw63dbnruwm3dpn5xg64tforc3", "e8fzxe2lon5zxix3bnr2gq2lom5f",
    "f9xgs3tforsw2ir2nfzgwzlom5a8", "g0xw63dbnzsxg5banruw4ir2nz4c",
    "h1zxk3tpobzgc3jan5uw4zdbmv2d", "i2xw24dpn5zgc3tforuw2ir2nf9e",
    "j3xgi2lomruw4zdbnrzgk3tpn5b6", "k4zxe3tporuwg2lofzxg63dbnc1a",
    "l5xw4ztponzxiylunfxg64tfmv7f", "m6zxk4tjorsxg5bamnxw2ir2nz3b",
    "n7xw63dbnruwm3dpn5xg64torc8e", "o8fzxe2lon5zxix3bnr2gq2lod4a",
]
# DGA-looking single-label domains that fail to resolve (NXDOMAIN burst)
DGA_DOMAINS = [
    "q7f3k9zx", "v2m8p1rt", "w5h4n6bd", "x9c2j7gk", "z3t8q4mf", "b6r1v9wp",
    "c4k7h2nx", "d8p3m5qz", "f1v6r9bt", "g5n2k8wd", "h9c4j1gx", "j3t7q2mf",
    "k6r9v4bp", "l2n5h8kd", "m8c1j6gz", "n4t3q9mf", "p7r2v5bk", "r1n8h4wd",
]


def uid(n):
    return "C" + format(n, "013d")


def fuid(n):
    return "F" + format(n, "013d")


class Gen:
    def __init__(self):
        self.conn = []
        self.dns = []
        self.http = []
        self.ssl = []
        self.x509 = []
        self._u = 0
        self._f = 0

    def nu(self):
        self._u += 1
        return uid(self._u)

    def nf(self):
        self._f += 1
        return fuid(self._f)

    def c(self, ts, oh, op, rh, rp, proto, service, dur, ob, rb, state,
          history="ShADadFf", opk=8, rpk=8):
        self.conn.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.orig_p": op, "id.resp_h": rh, "id.resp_p": rp,
            "proto": proto, "service": service, "duration": round(dur, 3),
            "orig_bytes": ob, "resp_bytes": rb, "conn_state": state,
            "history": history, "orig_pkts": opk, "resp_pkts": rpk,
        })

    def d(self, ts, oh, query, qtype, rcode, answers):
        self.dns.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.resp_h": RESOLVER, "id.resp_p": 53,
            "proto": "udp", "query": query, "qtype_name": qtype,
            "rcode_name": rcode, "answers": answers,
        })

    def h(self, ts, oh, rh, rp, method, host, uri, ua, rbl, rsbl, status):
        self.http.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.resp_h": rh, "id.resp_p": rp,
            "method": method, "host": host, "uri": uri, "user_agent": ua,
            "request_body_len": rbl, "response_body_len": rsbl,
            "status_code": status,
        })

    def s(self, ts, oh, rh, rp, sni, version, ja3, ja3s, validation, cert_fuid):
        self.ssl.append({
            "ts": round(BASE + ts, 3), "uid": self.nu(),
            "id.orig_h": oh, "id.resp_h": rh, "id.resp_p": rp,
            "server_name": sni, "version": version, "ja3": ja3, "ja3s": ja3s,
            "established": "T", "validation_status": validation,
            "cert_chain_fuids": [cert_fuid] if cert_fuid else [],
        })

    def cert(self, ts, subject, issuer, nvb, nva, keylen, san):
        f = self.nf()
        self.x509.append({
            "ts": round(BASE + ts, 3), "fuid": f,
            "certificate.subject": subject, "certificate.issuer": issuer,
            "certificate.not_valid_before": round(BASE + nvb, 3),
            "certificate.not_valid_after": round(BASE + nva, 3),
            "certificate.key_length": keylen,
            "san.dns": san,
            "self_signed": subject == issuer,
        })
        return f


def build():
    g = Gen()
    DAY = 86400

    # ---------------------------------------------------------------- baseline
    # Normal browsing: 7 workstations hit common SaaS/CDN over HTTPS all day.
    sites = [
        ("portal.corp.example", "203.0.113.10"),
        ("mail.corp.example", "203.0.113.12"),
        ("files.saas-suite.example", "203.0.113.20"),
        ("cdn.vendor.example", "198.51.100.30"),
        ("news.media-site.example", "203.0.113.40"),
    ]
    # one shared, well-known public CA issuer for all benign TLS
    ca = "CN=DigiTrust TLS CA G3,O=DigiTrust Inc,C=US"
    workstations = ["10.10.20.%d" % o for o in (40, 45, 48, 52, 55, 58, 60)]
    t = 15.0
    for day_slot in range(6):          # six browsing waves through the day
        for i, ws in enumerate(workstations):
            host, ip = sites[(i + day_slot) % len(sites)]
            g.d(t, ws, host, "A", "NOERROR", ip)
            t += 0.4
            cf = g.cert(t, "CN=%s,O=Example Corp,C=US" % host, ca,
                        -40 * DAY, 50 * DAY, 2048, [host])
            g.s(t, ws, ip, 443, host, "TLSv13", JA3_BROWSER, JA3S_STD,
                "ok", cf)
            g.c(t, ws, 40000 + i * 7 + day_slot, ip, 443, "tcp", "ssl",
                9.0 + i * 1.7, 2600 + i * 220, 60000 + i * 5000, "SF",
                opk=20 + i, rpk=55 + i)
            t += 7.0
        t += 90.0

    # Benign cleartext update GETs (a handful) + SPF TXT lookups.
    for i, ws in enumerate(workstations[:4]):
        g.h(600 + i * 50, ws, "203.0.113.11", 80, "GET", "updates.corp.example",
            "/pkg/catalog.json", CHROME, 0, 8400, 200)
        g.c(600 + i * 50, ws, 41000 + i, "203.0.113.11", 80, "tcp", "http",
            1.1, 500, 8400, "SF", opk=7, rpk=9)
        g.d(620 + i * 50, ws, "corp.example", "TXT", "NOERROR",
            "v=spf1 include:_spf.corp.example ~all")

    # Benign high-VOLUME DNS: a chatty app resolves a CDN many times (A records,
    # short low-entropy labels) -> volume alone must NOT look like a tunnel.
    for i in range(40):
        g.d(700 + i * 4, "10.10.20.45",
            "img%02d.cdn.vendor.example" % (i % 8), "A", "NOERROR",
            "198.51.100.%d" % (30 + i % 6))

    # Benign internal file-share baseline: workstations <-> file server on 445.
    # These are ESTABLISHED, recurring east-west pairs (the lateral-movement
    # baseline the hunter compares against).
    for i, ws in enumerate(workstations):
        for k in range(3):
            g.c(300 + i * 40 + k * 900, ws, 49000 + i * 3 + k,
                "10.10.30.20", 445, "tcp", "smb",
                2.0 + k, 4000 + k * 500, 22000 + k * 3000, "SF",
                opk=18, rpk=30)

    # Benign admin jump host does RDP to servers (expected east-west).
    for k in range(4):
        g.c(500 + k * 1200, "10.10.10.50", 50100 + k, "10.10.30.20", 3389,
            "tcp", "-", 300.0, 180000, 2400000, "SF", opk=2200, rpk=5200)

    # Benign EDR telemetry beacon: EVERY workstation calls the SAME vendor cloud
    # on a regular ~600s interval with a VALID CA cert and the COMMON agent JA3.
    # Periodic, yes -- but the destination is COMMON (stacked high) and trusted.
    edr_ip = "203.0.113.15"
    for i, ws in enumerate(workstations):
        cf = g.cert(50, "CN=telemetry.edr-vendor.example,O=EDR Vendor,C=US", ca,
                    -30 * DAY, 60 * DAY, 2048, ["telemetry.edr-vendor.example"])
        for k in range(18):
            bt = 50 + i * 3 + k * 600
            g.s(bt, ws, edr_ip, 443, "telemetry.edr-vendor.example",
                "TLSv13", JA3_EDR, JA3S_STD, "ok", cf)
            g.c(bt, ws, 52000 + i * 20 + k, edr_ip, 443, "tcp", "ssl",
                0.6, 900, 1400, "SF", opk=7, rpk=8)

    # Benign nightly backup: file server pushes a large archive to an APPROVED,
    # known destination (looks like exfil by volume, but dst is allowlisted).
    cf = g.cert(10, "CN=backup.corp-approved.example,O=Example Corp,C=US", ca,
                -20 * DAY, 70 * DAY, 2048, ["backup.corp-approved.example"])
    g.d(75000, "10.10.30.20", "backup.corp-approved.example", "A", "NOERROR",
        "203.0.113.60")
    g.s(75010, "10.10.30.20", "203.0.113.60", 443, "backup.corp-approved.example",
        "TLSv13", JA3_BROWSER, JA3S_STD, "ok", cf)
    g.c(75010, "10.10.30.20", 55000, "203.0.113.60", 443, "tcp", "ssl",
        1200.0, 900_000_000, 400_000, "SF", opk=620000, rpk=3000)

    # ============================================================ THE CAMPAIGN
    P0 = "10.10.20.52"   # patient zero (FIN-WS-07)

    # -- 1. HTTPS C2 beacon to 192.0.2.77:443, ~300s, 10% jitter -------------
    c2_ip = "192.0.2.77"
    # self-signed, short-validity cert; SNI pretends to be a CDN; CN mismatch.
    c2_cert = g.cert(1000, "CN=WIN-7K3D9F2.localdomain", "CN=WIN-7K3D9F2.localdomain",
                     -2 * DAY, 28 * DAY, 2048, ["telemetry.cdn-content.example"])
    jitter = [0, 22, -18, 9, -27, 14, -6, 25, -12, 3, -21, 17,
              -9, 28, -15, 6, -24, 11, -3, 19]  # deterministic +-10% of 300
    g.d(995, P0, "telemetry.cdn-content.example", "A", "NOERROR", c2_ip)
    ob_seq = [312, 318, 305, 322, 309, 316, 301, 327, 311, 319,
              306, 324, 303, 328, 314, 320, 308, 325, 302, 329]
    for k in range(20):
        bt = 1000 + k * 300 + jitter[k]
        g.s(bt, P0, c2_ip, 443, "telemetry.cdn-content.example",
            "TLSv12", JA3_C2, JA3S_STD, "self-signed certificate", c2_cert)
        g.c(bt, P0, 53200 + k, c2_ip, 443, "tcp", "ssl",
            0.8, ob_seq[k], 640 + (k % 5) * 12, "SF", opk=7, rpk=7)

    # -- 2. DNS tunnel + DGA NXDOMAIN burst from patient zero ----------------
    tun_parent = "sync.updates-cache.example"
    ts = 2600.0
    for i, ch in enumerate(TUNNEL_CHUNKS):
        qt = "TXT" if i % 3 else "CNAME"
        q = "%s.%02d.%s" % (ch, i, tun_parent)
        ans = "v=1;%s" % ch[:14] if qt == "TXT" else "%s.cdn.%s" % (ch[:10], tun_parent)
        g.d(ts + i * 2.0, P0, q, qt, "NOERROR", ans)
    # DGA-style failed callbacks (resolver returns NXDOMAIN) -> volume of NXs
    for i, dom in enumerate(DGA_DOMAINS):
        g.d(2555 + i * 1.3, P0, "%s.example" % dom, "A", "NXDOMAIN", "-")

    # -- 3. Lateral movement: NEW east-west pairs from patient zero ----------
    # FIN-WS-07 (a finance workstation) suddenly speaks SMB/WinRM/RDP to the DC
    # and the file server -- pairs that never appear in the baseline above.
    g.c(3200, P0, 54010, "10.10.10.10", 445, "tcp", "smb", 4.5, 9000, 3200,
        "SF", opk=30, rpk=20)                 # -> Domain Controller SMB
    g.c(3260, P0, 54011, "10.10.30.20", 445, "tcp", "smb", 6.0, 42000, 8000,
        "SF", opk=60, rpk=40)                 # -> file server SMB (admin$ copy)
    g.c(3330, P0, 54012, "10.10.30.20", 5985, "tcp", "http", 12.0, 5400, 2200,
        "SF", opk=25, rpk=22)                 # -> WinRM remote exec
    g.c(3420, P0, 54013, "10.10.30.20", 3389, "tcp", "-", 240.0, 90000, 1500000,
        "SF", opk=1400, rpk=3900)             # -> RDP to file server

    # -- 4. Bulk exfil from the pivoted file server to a RARE external dst ----
    exf_ip = "198.51.100.50"
    exf_cert = g.cert(4000, "CN=backup.archive-store.example,O=ArchiveStore,C=PA",
                      "CN=R3,O=Lets Encrypt,C=US", -3 * DAY, 87 * DAY, 2048,
                      ["backup.archive-store.example"])
    g.d(3995, "10.10.30.20", "backup.archive-store.example", "A", "NOERROR", exf_ip)
    # two long sessions, huge ORIGINATOR bytes, after the lateral movement.
    g.s(4000, "10.10.30.20", exf_ip, 443, "backup.archive-store.example",
        "TLSv13", JA3_EXFIL, JA3S_STD, "ok", exf_cert)
    g.c(4000, "10.10.30.20", 54100, exf_ip, 443, "tcp", "ssl",
        1480.0, 1_280_000_000, 220_000, "SF", opk=900000, rpk=2600)
    g.c(5600, "10.10.30.20", 54101, exf_ip, 443, "tcp", "ssl",
        680.0, 540_000_000, 90_000, "SF", opk=380000, rpk=1200)

    # -- 5. A single rare external hit from patient zero (tool stager) --------
    # Long-tail: one tiny connection to an address nothing else in the org used.
    stg_cert = g.cert(900, "CN=cdn.pkg-mirror.example,O=PkgMirror,C=US",
                      "CN=R3,O=Lets Encrypt,C=US", -5 * DAY, 85 * DAY, 2048,
                      ["cdn.pkg-mirror.example"])
    g.d(905, P0, "cdn.pkg-mirror.example", "A", "NOERROR", "203.0.113.200")
    g.s(910, P0, "203.0.113.200", 443, "cdn.pkg-mirror.example",
        "TLSv13", JA3_EXFIL, JA3S_STD, "ok", stg_cert)
    g.c(910, P0, 53100, "203.0.113.200", 443, "tcp", "ssl",
        3.0, 1200, 4_200_000, "SF", opk=20, rpk=3000)   # a download (tool)

    return g


def write_jsonl(path, rows):
    rows = sorted(rows, key=lambda r: r["ts"])
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return len(rows)


def main():
    ap = argparse.ArgumentParser(description="Generate synthetic Zeek-style logs.")
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--logdir", default=os.path.join(here, "..", "logs"))
    a = ap.parse_args()
    logdir = os.path.abspath(a.logdir)
    os.makedirs(logdir, exist_ok=True)

    g = build()
    n = {}
    n["conn.log"] = write_jsonl(os.path.join(logdir, "conn.log"), g.conn)
    n["dns.log"] = write_jsonl(os.path.join(logdir, "dns.log"), g.dns)
    n["http.log"] = write_jsonl(os.path.join(logdir, "http.log"), g.http)
    n["ssl.log"] = write_jsonl(os.path.join(logdir, "ssl.log"), g.ssl)
    n["x509.log"] = write_jsonl(os.path.join(logdir, "x509.log"), g.x509)
    for k, v in n.items():
        print("wrote %-12s %4d records" % (k, v))


if __name__ == "__main__":
    main()

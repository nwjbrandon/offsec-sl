#!/usr/bin/env python3
"""
gen_zeek_logs.py - SOC-200 Module 11 (Network Evasion and Tunneling).

Deterministic generator for the SYNTHETIC Zeek-style logs in ../logs/.
Everything it emits is BENIGN, fabricated traffic on RFC1918 / RFC5737 address
space only. It reproduces the *shape* of evasion and tunneling so you can build
detections against it; it generates NO real covert channel and contacts nothing.

  - Internal hosts:   10.10.10.0/24        (RFC1918)
  - "External" peers: 198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24 (RFC5737 TEST-NET)
  - Internal resolver: 10.10.10.53

Run:  python3 -I gen_zeek_logs.py            # writes conn/dns/ssl/http.log to ../logs
The committed logs in ../logs/ are a snapshot produced by this script (seed=200).
Change SEED or the knobs below to make fresh variants for extra practice.
"""
import os
import math
import random
import string

SEED = 200
rng = random.Random(SEED)

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.normpath(os.path.join(HERE, "..", "logs"))
T0 = 1731925800  # 2024-11-18 09:10:00 UTC, base epoch

# ---- hosts -----------------------------------------------------------------
VICTIM = "10.10.10.25"      # the "patient zero" that shows every evasion shape
NORMAL = "10.10.10.30"      # a well-behaved workstation (benign contrast)
NORMAL2 = "10.10.10.41"
RESOLVER = "10.10.10.53"
C2 = "203.0.113.50"         # the pretend C2 endpoint (TEST-NET-3)
C2_HTTP = "203.0.113.60"
WEB = "198.51.100.10"       # a normal web/CDN endpoint
NTP = "198.51.100.123"
CDN = "198.51.100.200"

# Common baseline JA3 (benign browsers/agents share a few); rare one stands out.
JA3_COMMON = ["a0e9f5d64349fb13191bc781f81f42e1", "cd08e31494f9531f560d64c695473da9"]
JA3_RARE = "e7d705a3286e19ea42f587b344ee6865"
JA3S = "ec74a5c51106f0419184d0dd08fb05bc"

rows = {"conn": [], "dns": [], "ssl": [], "http": []}


def uid():
    return "C" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(12))


def shannon(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# --- 1. BEACON with jitter (C2 over 443): regular ~60s +/- jitter, tiny bytes -
t = T0 + 30
for _ in range(45):
    u = uid()
    dur = round(rng.uniform(0.18, 0.42), 3)
    ob = rng.randint(180, 240)      # small, consistent request
    rb = rng.randint(300, 520)      # small, consistent reply
    rows["conn"].append([f"{t:.6f}", u, VICTIM, rng.randint(49152, 60000),
                         C2, 443, "tcp", "ssl", f"{dur}", ob, rb, "SF"])
    rows["ssl"].append([f"{t:.6f}", u, VICTIM, C2, 443,
                        "cdn.good-cloud.example", JA3_RARE, JA3S, "TLSv1.2"])
    t += 60 + rng.uniform(-6, 6)    # ~10% jitter

# --- 2. BENIGN periodic NTP: very regular but service=ntp on port 123 ---------
t = T0 + 5
for _ in range(32):
    rows["conn"].append([f"{t:.6f}", uid(), NORMAL, 123, NTP, 123, "udp", "ntp",
                         "0.001", 48, 48, "SF"])
    t += 64 + rng.uniform(-0.5, 0.5)

# --- 3. BENIGN irregular web browsing: varied intervals, large replies --------
t = T0 + 12
for _ in range(20):
    u = uid()
    rb = rng.randint(14000, 480000)
    rows["conn"].append([f"{t:.6f}", u, NORMAL, rng.randint(49152, 60000),
                         WEB, 443, "tcp", "ssl", f"{round(rng.uniform(0.3,6.0),3)}",
                         rng.randint(400, 3000), rb, "SF"])
    rows["ssl"].append([f"{t:.6f}", u, NORMAL, WEB, 443, "www.example.com",
                        rng.choice(JA3_COMMON), JA3S, "TLSv1.3"])
    t += rng.uniform(4, 380)

# --- 4. DNS TUNNELING: high volume, high-entropy labels, TXT, one parent ------
t = T0 + 40
for _ in range(62):
    label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(rng.randint(28, 34)))
    q = f"{label}.t.evil-tun.example"
    rows["dns"].append([f"{t:.6f}", uid(), VICTIM, RESOLVER, q, "TXT", "NOERROR",
                        "aGVsbG8gdGhpcyBpcyBiZW5pZ24="])
    t += rng.uniform(0.4, 2.5)

# --- 5. BENIGN high-volume CDN DNS: many queries, LOW entropy, A records ------
t = T0 + 8
for i in range(46):
    q = f"img{i:03d}.cdn-good.example"
    rows["dns"].append([f"{t:.6f}", uid(), NORMAL, RESOLVER, q, "A", "NOERROR", CDN])
    t += rng.uniform(0.2, 1.5)

# --- 6. BENIGN ordinary DNS: a handful of common lookups ----------------------
for name in ["www.example.com", "update.example.net", "mail.example.org",
             "ntp.example.net", "www.example.com", "portal.example.com"]:
    rows["dns"].append([f"{T0 + rng.randint(0, 2000):.6f}", uid(), NORMAL2, RESOLVER,
                        name, "A", "NOERROR", WEB])

# --- 7. PROTOCOL MISMATCH / HTTP C2 on 443: Zeek labels service=http on 443 ---
t = T0 + 50
for _ in range(20):
    u = uid()
    rows["conn"].append([f"{t:.6f}", u, VICTIM, rng.randint(49152, 60000),
                         C2_HTTP, 443, "tcp", "http", "0.12",
                         rng.randint(120, 160), rng.randint(200, 260), "SF"])
    rows["http"].append([f"{t:.6f}", u, VICTIM, C2_HTTP, 443, "POST",
                        "cdn.good-cloud.example", "/api/v1/updates",
                        "Mozilla/4.0 (compatible; MSIE 6.0)", 200])
    t += 120 + rng.uniform(-10, 10)

# --- 8. DOMAIN FRONTING shape: SNI=allowed CDN, inner HTTP Host differs -------
#     (visible only where a TLS-inspecting proxy exposes the inner Host header)
t = T0 + 70
for _ in range(10):
    u = uid()
    rows["conn"].append([f"{t:.6f}", u, VICTIM, rng.randint(49152, 60000),
                         CDN, 443, "tcp", "ssl", "0.20", 300, 600, "SF"])
    rows["ssl"].append([f"{t:.6f}", u, VICTIM, CDN, 443,
                        "cdn.fastly-good.example", JA3_RARE, JA3S, "TLSv1.2"])
    rows["http"].append([f"{t:.6f}", u, VICTIM, CDN, 443, "GET",
                        "secret-c2.evil-tun.example", "/beacon",
                        "Mozilla/4.0 (compatible; MSIE 6.0)", 200])
    t += 300 + rng.uniform(-20, 20)

# --- 9. BENIGN HTTP on 80: normal browsing, normal UA ------------------------
t = T0 + 15
for i in range(12):
    u = uid()
    rows["conn"].append([f"{t:.6f}", u, NORMAL, rng.randint(49152, 60000),
                         WEB, 80, "tcp", "http", f"{round(rng.uniform(0.1,2.0),3)}",
                         rng.randint(300, 800), rng.randint(2000, 90000), "SF"])
    rows["http"].append([f"{t:.6f}", u, NORMAL, WEB, 80, "GET", "www.example.com",
                        f"/page{i}.html",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/121.0", 200])
    t += rng.uniform(3, 90)

# --- 10. ICMP TUNNELING shape: many ICMP with oversized payloads --------------
t = T0 + 25
for _ in range(40):
    rows["conn"].append([f"{t:.6f}", uid(), VICTIM, 8, C2, 0, "icmp", "-",
                         "0.002", rng.randint(1100, 1472), rng.randint(1100, 1472), "OTH"])
    t += rng.uniform(1.0, 3.0)

# --- 11. BENIGN ICMP: a few tiny pings ---------------------------------------
t = T0 + 6
for _ in range(6):
    rows["conn"].append([f"{t:.6f}", uid(), NORMAL, 8, WEB, 0, "icmp", "-",
                         "0.001", 56, 56, "SF"])
    t += rng.uniform(1.0, 2.0)


# ---- writers (Zeek TSV) -----------------------------------------------------
HEADERS = {
    "conn": ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
             "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state"],
    "dns": ["ts", "uid", "id.orig_h", "id.resp_h", "query", "qtype_name",
            "rcode_name", "answers"],
    "ssl": ["ts", "uid", "id.orig_h", "id.resp_h", "id.resp_p", "server_name",
            "ja3", "ja3s", "version"],
    "http": ["ts", "uid", "id.orig_h", "id.resp_h", "id.resp_p", "method", "host",
             "uri", "user_agent", "status_code"],
}
PATHS = {"conn": "conn.log", "dns": "dns.log", "ssl": "ssl.log", "http": "http.log"}


def write(name):
    data = sorted(rows[name], key=lambda r: float(r[0]))
    path = os.path.join(OUT, PATHS[name])
    with open(path, "w") as f:
        f.write("#separator \\x09\n")
        f.write(f"#path\t{name}\n")
        f.write("#fields\t" + "\t".join(HEADERS[name]) + "\n")
        for r in data:
            f.write("\t".join(str(x) for x in r) + "\n")
    print(f"wrote {path}  ({len(data)} rows)")


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for n in ("conn", "dns", "ssl", "http"):
        write(n)

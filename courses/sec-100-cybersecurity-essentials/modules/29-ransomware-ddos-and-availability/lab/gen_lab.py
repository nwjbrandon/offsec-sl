#!/usr/bin/env python3
"""
gen_lab.py - (re)build the Module 29 lab datasets deterministically.

The lab ships with the data already generated, so you do NOT need to run this.
It is here for transparency and so an instructor can regenerate or tweak the
scenario. It writes:

  data/backup/        clean known-good snapshot (taken 01:00) - the recovery source
  data/production/    live working set just before the simulated hit
  data/incident.txt   the incident timeline used for RTO/RPO
  logs/access.log     web access log containing a layer-7 (application) flood

Run:  python3 gen_lab.py     (overwrites the above under this lab directory)
"""
import os
import random
import datetime
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))

RECOVERY_MARKER = "R3STORE-OK-7F3A2C"
DDOS_MARKER = "DR-FAILOVER-9K42"


def build_fileshare():
    backup = os.path.join(HERE, "data", "backup")
    prod = os.path.join(HERE, "data", "production")
    for d in (backup, prod):
        if os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(os.path.join(d, "records"))
        os.makedirs(os.path.join(d, "docs"))

    # files present in BOTH the 01:00 backup and in production
    common = {
        "records/ledger.csv": (
            "date,account,amount,note\n"
            "2026-05-28,ACC-1001,250.00,invoice\n"
            "2026-05-29,ACC-1002,400.00,invoice\n"
            f"2026-05-30,ACC-SYS,0.00,{RECOVERY_MARKER}\n"
            "2026-05-31,ACC-1003,125.50,refund\n"
        ),
        "records/customers.csv":
            "id,name,tier\n1001,Acme Co,gold\n1002,Globex,silver\n1003,Initech,bronze\n",
        "docs/handbook.md": "# Operations Handbook\n\nBack up nightly. Test restores monthly.\n",
        "docs/config.ini": "[app]\nname=northwind\nmode=production\nbackup=nightly\n",
        "README.txt": "Northwind Labs working file share. Do not store secrets here.\n",
    }
    for rel, text in common.items():
        for base in (backup, prod):
            with open(os.path.join(base, rel), "w") as fh:
                fh.write(text)

    # work saved AFTER the backup, BEFORE the incident: only in production (RPO gap)
    with open(os.path.join(prod, "records", "new_order_0601.csv"), "w") as fh:
        fh.write("date,account,amount,note\n2026-06-01,ACC-1004,980.00,new order placed 08:30\n")

    incident = (
        "Incident timeline (all times 2026-06-01, 24h clock)\n"
        "----------------------------------------------------\n"
        "01:00  Last successful nightly backup completed and verified\n"
        "08:30  Finance saves records/new_order_0601.csv (post-backup work)\n"
        "09:00  Ransomware detonates; file encryption begins (OUTAGE START)\n"
        "09:20  SOC alert fires on mass-rename + ransom note; responders engage\n"
        "09:25  Affected host isolated from the network\n"
        "11:30  Clean backup validated, restore begins\n"
        "13:00  Restore complete, data verified, service back online (RECOVERY)\n"
    )
    with open(os.path.join(HERE, "data", "incident.txt"), "w") as fh:
        fh.write(incident)


def build_log():
    rng = random.Random(29_2026)
    log = []

    def line(ip, dt, method, path, status, size, ua):
        ts = dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
        return (dt, f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"')

    legit_ips = [f"198.51.100.{n}" for n in (10, 11, 12, 13, 14, 20, 21, 22, 23, 24)]
    legit_paths = ["/", "/index.html", "/about", "/products", "/products/42",
                   "/static/app.css", "/static/app.js", "/favicon.ico", "/contact"]
    browsers = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/126.0",
    ]

    t = datetime.datetime(2026, 6, 1, 8, 50, 0)
    end = datetime.datetime(2026, 6, 1, 9, 30, 0)
    while t < end:
        for _ in range(rng.randint(6, 10)):
            ip = rng.choice(legit_ips)
            path = rng.choice(legit_paths)
            dt = t.replace(second=rng.randint(0, 59))
            status = 200 if path != "/products/42" else rng.choice([200, 200, 304])
            log.append(line(ip, dt, "GET", path, status, rng.randint(200, 4000),
                            rng.choice(browsers)))
        t += datetime.timedelta(minutes=1)

    # buried legitimate ops health-check carrying the DR marker
    log.append(line("198.51.100.10", datetime.datetime(2026, 6, 1, 9, 5, 17), "GET",
                    f"/internal/dr-status?marker={DDOS_MARKER}", 200, 128,
                    "ops-healthcheck/1.4"))

    # layer-7 flood: one dominant source, expensive /search endpoint, 150 rpm x 5 min
    attack_ip = "203.0.113.77"
    flood_start = datetime.datetime(2026, 6, 1, 9, 0, 0)
    for m in range(5):
        minute = flood_start + datetime.timedelta(minutes=m)
        for i in range(150):
            dt = minute.replace(second=i % 60)
            status = 503 if rng.random() < 0.15 else 200
            log.append(line(attack_ip, dt, "GET", f"/search?q=term{rng.randint(100000, 999999)}",
                            status, rng.randint(5000, 9000), "python-requests/2.31"))

    # minor nuisance sources so "top talker" is a genuine finding
    for nip in ("203.0.113.90", "203.0.113.91", "203.0.113.92"):
        for _ in range(rng.randint(20, 35)):
            dt = flood_start + datetime.timedelta(seconds=rng.randint(0, 300))
            log.append(line(nip, dt, "GET", f"/search?q=term{rng.randint(100000, 999999)}",
                            rng.choice([200, 503]), rng.randint(5000, 9000),
                            "python-requests/2.31"))

    log.sort(key=lambda x: x[0])
    os.makedirs(os.path.join(HERE, "logs"), exist_ok=True)
    with open(os.path.join(HERE, "logs", "access.log"), "w") as fh:
        for _dt, ln in log:
            fh.write(ln + "\n")


if __name__ == "__main__":
    build_fileshare()
    build_log()
    print("Rebuilt data/backup, data/production, data/incident.txt and logs/access.log")

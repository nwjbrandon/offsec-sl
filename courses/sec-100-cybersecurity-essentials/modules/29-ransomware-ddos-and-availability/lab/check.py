#!/usr/bin/env python3
"""
check.py - offline grader for the SEC-100 Module 29 lab
(Ransomware, DDoS, and Availability).

It grades two offline, defensive exercises:

  PART A - backup-and-recovery drill
    1. affected_files   - which files the simulated hit locked (detection)
    2. restore on disk  - data/restored/ holds the recovered good files
    3. recovery_marker  - the marker recovered from the restored ledger
    4. lost_file        - the post-backup file a restore cannot bring back (RPO)
    5. rpo/rto minutes  - computed from data/incident.txt

  PART B - DDoS-resilience log analysis (logs/access.log)
    6. top_source_ip    - the dominant flood source
    7. peak_rpm         - that source's peak requests in a single minute
    8. flood_endpoint   - the endpoint being hammered
    9. attack_type      - layer-7 / application-layer flood
   10. ddos_marker      - the buried legitimate ops request's marker

Everything is local and offline. Nothing here is malware; the "hit" is a
reversible benign stand-in (see simulate_hit.py).

Run:  python3 check.py
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
BACKUP = os.path.join(DATA, "backup")
RESTORED = os.path.join(DATA, "restored")

# --- expected values (Part A derives most of these from shipped data) --------
EXPECTED_AFFECTED = sorted([
    "README.txt",
    "docs/config.ini",
    "docs/handbook.md",
    "records/customers.csv",
    "records/ledger.csv",
    "records/new_order_0601.csv",
])
RECOVERY_MARKER = "R3STORE-OK-7F3A2C"
LOST_FILE = "records/new_order_0601.csv"
RPO_MIN = 480   # outage start 09:00 - last good backup 01:00
RTO_MIN = 240   # restore complete 13:00 - outage start 09:00

# --- Part B expected values --------------------------------------------------
TOP_IP = "203.0.113.77"
PEAK_RPM = 150
FLOOD_ENDPOINT = "/search"
DDOS_MARKER = "DR-FAILOVER-9K42"
ATTACK_TOKENS = {
    "applicationlayer", "application", "applayer", "app", "layer7", "l7",
    "httpflood", "http", "l7flood",
}


def load_sub():
    path = os.path.join(HERE, "submission.json")
    if not os.path.exists(path):
        print("[!] submission.json not found.")
        print("    Copy submission.template.json to submission.json and fill it in.")
        sys.exit(2)
    with open(path) as fh:
        return json.load(fh)


def norm(s):
    return "".join(c for c in str(s).lower() if c.isalnum())


def file_hashes(root):
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = os.path.join(dirpath, name)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            with open(p, "rb") as fh:
                out[rel] = hashlib.sha256(fh.read()).hexdigest()
    return out


def as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def grade():
    sub = load_sub()
    passed = 0
    checks = []  # (label, ok)

    # -- 1. affected files -----------------------------------------------
    got = sorted(str(x).replace("\\", "/") for x in sub.get("affected_files", []))
    checks.append(("A1 affected_files (detection)", got == EXPECTED_AFFECTED))

    # -- 2. restore on disk ----------------------------------------------
    restore_ok = False
    if os.path.isdir(RESTORED):
        want = file_hashes(BACKUP)
        have = file_hashes(RESTORED)
        # every known-good backup file must be present and identical in restored/
        restore_ok = all(have.get(k) == v for k, v in want.items()) and len(want) > 0
    checks.append(("A2 restore to data/restored/ matches backup", restore_ok))

    # -- 3. recovery marker ----------------------------------------------
    checks.append(("A3 recovery_marker", str(sub.get("recovery_marker", "")).strip() == RECOVERY_MARKER))

    # -- 4. lost (unrecoverable) file ------------------------------------
    checks.append(("A4 lost_file (RPO data loss)",
                   str(sub.get("lost_file", "")).replace("\\", "/").strip() == LOST_FILE))

    # -- 5. RPO / RTO -----------------------------------------------------
    checks.append(("A5 rpo_minutes", as_int(sub.get("rpo_minutes")) == RPO_MIN))
    checks.append(("A6 rto_minutes", as_int(sub.get("rto_minutes")) == RTO_MIN))

    # -- 6-10. DDoS -------------------------------------------------------
    checks.append(("B1 top_source_ip", str(sub.get("top_source_ip", "")).strip() == TOP_IP))
    peak = as_int(sub.get("peak_rpm"))
    checks.append(("B2 peak_rpm", peak is not None and abs(peak - PEAK_RPM) <= 2))
    checks.append(("B3 flood_endpoint",
                   str(sub.get("flood_endpoint", "")).strip().split("?")[0] == FLOOD_ENDPOINT))
    checks.append(("B4 attack_type (layer-7 / app-layer)",
                   norm(sub.get("attack_type", "")) in ATTACK_TOKENS))
    checks.append(("B5 ddos_marker", str(sub.get("ddos_marker", "")).strip() == DDOS_MARKER))

    width = max(len(lbl) for lbl, _ in checks)
    for lbl, ok in checks:
        dots = "." * (width + 4 - len(lbl))
        print(f"[{'PASS' if ok else 'FAIL'}] {lbl} {dots} {'ok' if ok else 'review'}")
        passed += 1 if ok else 0

    total = len(checks)
    print(f"\nScore: {passed}/{total}")
    if passed == total:
        print("All checks passed. Finish the capstone write-up in Exercise 7.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(grade())

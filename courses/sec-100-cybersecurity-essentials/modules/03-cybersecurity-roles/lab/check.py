#!/usr/bin/env python3
"""Offline checker for the SEC-100 Module 03 (Cybersecurity Roles) lab.

Stdlib only. It grades Parts A, B, and C without storing the solutions in plain
text: each expected answer is kept as a salted SHA-256 hash, so the file tells
you whether you are right, never what the right answer is.

Usage:
    python3 check.py answers.txt

Fill in answers.txt (copied from answers_template.txt) using the role tokens in
scenario.md. Parts D and E are self-assessed and are not graded here.
"""
import hashlib
import re
import sys

SALT = "sec100-m03"

# --- expected answers, stored only as salted hashes -------------------------
TASK_HASHES = {
    "T01": "d7841b4c44c7334ed575a1d800d0a8f90e2c69008846028275a906cd26610f12",
    "T02": "c3b2c0653de331689655797640d2f2b4bedf1021e7178882bbe53e344dc07eb5",
    "T03": "377322984c30e576f8d0281a17d659eea6ef566c1960fbaa97bbfe17fcf5d549",
    "T04": "d3549b8d9dbb7749f24e4ffc41f4db8d9139b7d9e80e07506ceacd45afd959c1",
    "T05": "ea7c740b3b0202bc9502a5f73b293b203b54b15149a1f29f58d373ef568b6107",
    "T06": "358494c43881dee797c8c6c7c892e7cb6bea0bc28b5f25240b292bd2160dd9d5",
    "T07": "0e6f531e310f0ac03d9e3eedeb072dd608fe14311dad717434b948341210ccfa",
    "T08": "f44529b56c7860971a51306cd1d98a9fe3bd2db2703bb2175f94813c6c7bcd6a",
    "T09": "e6480a838b0184da54597e0fb2850ae477806dff7dc144867fab890d2c36e9b1",
    "T10": "53b9bbcc0463f6c08ac608cb121b3239e06abbd1719602b98fe24c16fecaadf8",
    "T11": "a040696dd76ad71544afa22534c392e9fd94e0ebbc85f314882e6dcbd24719aa",
    "T12": "9c90ed99d33c76b8f839757f2eb64733c382861034e7d87a3294b43145038214",
}
LANE_HASHES = {
    "soc": "a4b55e0ff2606129682a9a10f71c5a0db11efc29c8e435dd9802c513d3862296",
    "dfir": "a4b55e0ff2606129682a9a10f71c5a0db11efc29c8e435dd9802c513d3862296",
    "threat-hunting": "a4b55e0ff2606129682a9a10f71c5a0db11efc29c8e435dd9802c513d3862296",
    "detection-engineering": "b48bcad560a4b4b0e2532c4b98b827a606304c74a309550ecc2d3c5e8184b014",
    "appsec": "b48bcad560a4b4b0e2532c4b98b827a606304c74a309550ecc2d3c5e8184b014",
    "security-engineering": "b48bcad560a4b4b0e2532c4b98b827a606304c74a309550ecc2d3c5e8184b014",
    "grc": "5df16ee71ce3d353d5b52b8dc497ea7a1e757d8b67399d881866fb4f980d2637",
    "ciso": "5df16ee71ce3d353d5b52b8dc497ea7a1e757d8b67399d881866fb4f980d2637",
    "risk-management": "5df16ee71ce3d353d5b52b8dc497ea7a1e757d8b67399d881866fb4f980d2637",
}
# Core responders for the Part C incident (salted hashes of the role tokens).
INCIDENT_HASHES = {
    "377322984c30e576f8d0281a17d659eea6ef566c1960fbaa97bbfe17fcf5d549",  # detect/triage
    "d3549b8d9dbb7749f24e4ffc41f4db8d9139b7d9e80e07506ceacd45afd959c1",  # investigate/contain
    "f44529b56c7860971a51306cd1d98a9fe3bd2db2703bb2175f94813c6c7bcd6a",  # attribution/IOCs
    "9c90ed99d33c76b8f839757f2eb64733c382861034e7d87a3294b43145038214",  # leadership
    "d7841b4c44c7334ed575a1d800d0a8f90e2c69008846028275a906cd26610f12",  # breach notification
    "c3b2c0653de331689655797640d2f2b4bedf1021e7178882bbe53e344dc07eb5",  # prevent recurrence
}
INCIDENT_MIN = 5  # name at least this many of the core responders to pass Part C


def canon(s):
    s = s.strip().lower()
    s = re.sub(r"[\s_]+", "-", s)
    s = re.sub(r"[^a-z0-9-]", "", s)
    s = re.sub(r"-+", "-", s).strip("-")
    return s


def h(s):
    return hashlib.sha256((SALT + ":" + canon(s)).encode()).hexdigest()


def parse(path):
    section = None
    tasks, lanes, incident = {}, {}, []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^\[(\w+)\]$", line)
            if m:
                section = m.group(1)
                continue
            if section == "incident":
                incident.append(line)
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip()
                if not v:
                    continue
                if section == "tasks":
                    tasks[k.upper()] = v
                elif section == "lanes":
                    lanes[canon(k)] = v
    return tasks, lanes, incident


def grade_map(given, hashes, label):
    correct = 0
    print(f"\n== {label} ==")
    for key in hashes:
        val = given.get(key, given.get(canon(key)))
        if val is None:
            print(f"  [ -- ] {key}: (blank)")
            continue
        if h(val) == hashes[key]:
            print(f"  [ OK ] {key}")
            correct += 1
        else:
            print(f"  [ XX ] {key}: '{val}' is not the owner -- reconsider")
    print(f"  -> {correct}/{len(hashes)} correct")
    return correct, len(hashes)


def grade_incident(given):
    print("\n== Part C: incident collaboration ==")
    hit = set()
    for role in given:
        if h(role) in INCIDENT_HASHES:
            hit.add(h(role))
            print(f"  [ OK ] {canon(role)} is a core responder")
        else:
            print(f"  [ ?? ] {canon(role)} (plausible but not a scored core responder)")
    print(f"  -> {len(hit)}/{len(INCIDENT_HASHES)} core responders named "
          f"(need {INCIDENT_MIN} to pass)")
    return len(hit) >= INCIDENT_MIN


def main():
    if len(sys.argv) != 2:
        print("usage: python3 check.py answers.txt")
        return 2
    tasks, lanes, incident = parse(sys.argv[1])
    tc, tt = grade_map(tasks, TASK_HASHES, "Part A: who owns this task?")
    lc, lt = grade_map(lanes, LANE_HASHES, "Part B: which lane?")
    inc_ok = grade_incident(incident)

    print("\n== Summary ==")
    a_ok = tc == tt
    b_ok = lc == lt
    print(f"  Part A: {'PASS' if a_ok else 'fail'} ({tc}/{tt})")
    print(f"  Part B: {'PASS' if b_ok else 'fail'} ({lc}/{lt})")
    print(f"  Part C: {'PASS' if inc_ok else 'fail'}")
    print("  Parts D and E are self-assessed (see scenario.md).")
    if a_ok and b_ok and inc_ok:
        print("\nAll graded sections passed. Now complete Parts D and E in writing.")
        return 0
    print("\nKeep going -- re-read the role descriptions in content.md and retry.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

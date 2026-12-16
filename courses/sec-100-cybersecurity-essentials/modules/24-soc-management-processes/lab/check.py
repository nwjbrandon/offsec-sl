#!/usr/bin/env python3
"""Offline checker for the SEC-100 Module 24 (SOC Management Processes) lab.

Stdlib only. Grades Part A (prioritisation order), Part B (true/false positive
classification) and Part D (SOC metrics). Each expected answer is stored as a
salted SHA-256 hash, so this file tells you WHETHER you are right, never WHAT the
right answer is. Parts C and E are written and self-assessed (see scenario.md).

Usage:
    python3 check.py answers.txt
"""
import hashlib
import re
import sys

SALT = "sec100-m24"

# --- expected answers, stored only as salted hashes -------------------------
# Part A: the correct priority order, rank 1 (work first) .. rank 8 (work last).
ORDER_HASHES = {
    "R01": "1ee6f2b7f8d5fffca7f1a940f94e45bd732af78a8c42698da48e7f90d0460038",
    "R02": "138e7701ccb4effc0d24aabf0756f86e63b751cd7c746c4d8257d94f50cd3bd0",
    "R03": "c224e65580f7f3e9532ec696a21353c02e30f16e3e3c1ea832e8a286e3aa3403",
    "R04": "e4544f778e1836107abdf8aea4f4084b2e3030611edb8d8221269a4bc2a4481e",
    "R05": "e2c29e2b49ffac52b341354512e8413b161b0c7aa99ed777660997f262ab6a4a",
    "R06": "4ec5ae7ab60cb7b6dec6089283f6d0c68809bf9e7644e9c33ce8c0f721b5e157",
    "R07": "aec8223319ae6d75f68c00ac460add9b4a86b0ef978f1874ac1718f62eee8823",
    "R08": "ceb1f02ed0a738df387677d930d588c1de5c1c9414c918660e4f029aaee7e696",
}
# Part B: tp/fp per alert.
TPFP_HASHES = {
    "A01": "48b348244d621e4982e6a4d9ba25b2a86a3e8886d8fc8e3df4091baf581686eb",
    "A02": "48b348244d621e4982e6a4d9ba25b2a86a3e8886d8fc8e3df4091baf581686eb",
    "A03": "48b348244d621e4982e6a4d9ba25b2a86a3e8886d8fc8e3df4091baf581686eb",
    "A04": "48b348244d621e4982e6a4d9ba25b2a86a3e8886d8fc8e3df4091baf581686eb",
    "A05": "bde8b007674d3064b6166d54bed3ff67c49d8eebe840574ed43c969eb64c7a89",
    "A06": "bde8b007674d3064b6166d54bed3ff67c49d8eebe840574ed43c969eb64c7a89",
    "A07": "48b348244d621e4982e6a4d9ba25b2a86a3e8886d8fc8e3df4091baf581686eb",
    "A08": "bde8b007674d3064b6166d54bed3ff67c49d8eebe840574ed43c969eb64c7a89",
}
# Part D: computed metrics (whole minutes; fprate is a percentage, one decimal).
METRIC_HASHES = {
    "mttd": "8434f18001a74c98cc15a710d165ba2924add880e629006ee1fc52b5318734e6",
    "ack": "78fdf9eb54f4f2f000ba081239e601546796eafccb88cc7b530312125eb3aaac",
    "mttr": "a0e98c41c9f8ba0dcb5806201e45f44a8ced5f5028ad9cc89a4a0278525f71c8",
    "dwell": "f5e53a75cc82d84dd38d8a617e65426be7fc0f813efac99b3ba0b69cea635090",
    "fprate": "4a835c93aa9ef96d7723c5e9bdfac0ef947977313ae414893bcf06b0a2292bf0",
}
METRIC_ORDER = ["mttd", "ack", "mttr", "dwell", "fprate"]


def canon(s):
    """Normalise a token: lowercase, spaces/underscores to hyphen, keep [a-z0-9.-]."""
    s = s.strip().lower()
    s = re.sub(r"[\s_]+", "-", s)
    s = re.sub(r"[^a-z0-9.-]", "", s)
    s = re.sub(r"-+", "-", s).strip("-")
    return s


def canon_metric(s):
    """Metric values: drop a trailing % and whitespace, keep digits and one dot."""
    s = s.strip().lower().rstrip("%").strip()
    return canon(s)


def h(s):
    return hashlib.sha256((SALT + ":" + canon(s)).encode()).hexdigest()


def hm(s):
    return hashlib.sha256((SALT + ":" + canon_metric(s)).encode()).hexdigest()


def parse(path):
    section = None
    order, tpfp, metrics = [], {}, {}
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^\[(\w+)\]$", line)
            if m:
                section = m.group(1).lower()
                continue
            if section == "order":
                order.append(line)
            elif "=" in line:
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip()
                if not v:
                    continue
                if section == "tpfp":
                    tpfp[k.upper()] = v
                elif section == "metrics":
                    metrics[k.lower()] = v
    return order, tpfp, metrics


def grade_order(order):
    print("\n== Part A: prioritise the queue ==")
    if len(order) != len(ORDER_HASHES):
        print(f"  [ !! ] expected {len(ORDER_HASHES)} alert IDs under [order], "
              f"found {len(order)}.")
    correct = 0
    for i in range(len(ORDER_HASHES)):
        rank = f"R{i + 1:02d}"
        given = order[i] if i < len(order) else None
        if given is None:
            print(f"  [ -- ] rank {i + 1}: (blank)")
            continue
        if h(given) == ORDER_HASHES[rank]:
            print(f"  [ OK ] rank {i + 1}: {given.upper()}")
            correct += 1
        else:
            print(f"  [ XX ] rank {i + 1}: {given.upper()} is not what belongs here")
    print(f"  -> {correct}/{len(ORDER_HASHES)} positions correct")
    return correct == len(ORDER_HASHES)


def grade_tpfp(tpfp):
    print("\n== Part B: true positive vs false positive ==")
    correct = 0
    for key in sorted(TPFP_HASHES):
        val = tpfp.get(key)
        if val is None:
            print(f"  [ -- ] {key}: (blank)")
            continue
        if h(val) == TPFP_HASHES[key]:
            print(f"  [ OK ] {key}")
            correct += 1
        else:
            print(f"  [ XX ] {key}: '{val}' -- reconsider (check the context/baselines)")
    print(f"  -> {correct}/{len(TPFP_HASHES)} correct")
    return correct == len(TPFP_HASHES)


def grade_metrics(metrics):
    print("\n== Part D: SOC metrics ==")
    correct = 0
    for key in METRIC_ORDER:
        val = metrics.get(key)
        if val is None:
            print(f"  [ -- ] {key}: (blank)")
            continue
        if hm(val) == METRIC_HASHES[key]:
            print(f"  [ OK ] {key}")
            correct += 1
        else:
            print(f"  [ XX ] {key}: '{val}' -- recompute from timeline.md / alerts.json")
    print(f"  -> {correct}/{len(METRIC_HASHES)} correct")
    return correct == len(METRIC_HASHES)


def main():
    if len(sys.argv) != 2:
        print("usage: python3 check.py answers.txt")
        return 2
    order, tpfp, metrics = parse(sys.argv[1])
    a_ok = grade_order(order)
    b_ok = grade_tpfp(tpfp)
    d_ok = grade_metrics(metrics)

    print("\n== Summary ==")
    print(f"  Part A (prioritisation): {'PASS' if a_ok else 'fail'}")
    print(f"  Part B (TP/FP):          {'PASS' if b_ok else 'fail'}")
    print(f"  Part D (metrics):        {'PASS' if d_ok else 'fail'}")
    print("  Parts C and E are written and self-assessed (see scenario.md / answers).")
    if a_ok and b_ok and d_ok:
        print("\nAll graded sections passed. Now complete Parts C and E in writing.")
        return 0
    print("\nKeep going -- re-read content.md (Walkthroughs 1, 2 and 4) and retry.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

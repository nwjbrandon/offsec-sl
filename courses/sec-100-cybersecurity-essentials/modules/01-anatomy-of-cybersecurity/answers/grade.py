#!/usr/bin/env python3
"""Grader for the Anatomy of Cybersecurity lab.

Unlike lab/check.py (which only checks completeness), this script knows the
answer key for the two exercises that have objectively correct answers:

  * Exercise 3 - CIA classification of incidents I1..I10
  * Exercise 4 - type/category of controls C1..C8

Exercises 1, 2, 5 and 6 are judgement-based (there is no single right answer);
the written answer key in README.md gives model responses to compare against,
so this grader only confirms they are present.

Usage:
    python3 grade.py ../lab/my-answers.json

Stdlib only. Safe to run isolated:  python3 -I grade.py ../lab/my-answers.json
"""
import json
import sys

# Exercise 3 key.  required = must be present; allowed = the full acceptable set
# (required plus any defensible secondary property).
CIA_KEY = {
    "I1":  (("confidentiality",),              {"confidentiality"}),
    "I2":  (("availability",),                 {"availability"}),
    "I3":  (("availability",),                 {"availability"}),
    "I4":  (("confidentiality",),              {"confidentiality"}),
    "I5":  (("integrity",),                    {"integrity", "authenticity"}),
    "I6":  (("availability",),                 {"availability", "integrity"}),
    "I7":  (("integrity",),                    {"integrity"}),
    "I8":  (("non-repudiation",),              {"non-repudiation", "integrity"}),
    "I9":  (("authenticity",),                 {"authenticity"}),
    "I10": (("availability",),                 {"availability"}),
}

# Exercise 4 key: (type, category)
CTRL_KEY = {
    "C1": ("preventive", "technical"),
    "C2": ("corrective", "technical"),
    "C3": ("preventive", "administrative"),
    "C4": ("detective", "technical"),
    "C5": ("preventive", "physical"),
    "C6": ("preventive", "technical"),
    "C7": ("corrective", "administrative"),
    "C8": ("detective", "physical"),
}


def norm(v):
    return v.strip().lower() if isinstance(v, str) else v


def grade_ex3(data):
    ans = data.get("exercise3_cia", {})
    if not isinstance(ans, dict):
        print("  Exercise 3: missing or malformed; skipping.")
        return 0, len(CIA_KEY)
    correct = 0
    for iid, (required, allowed) in CIA_KEY.items():
        given = {norm(x) for x in ans.get(iid, []) if isinstance(x, str)}
        req = set(required)
        ok = req.issubset(given) and given.issubset(allowed)
        mark = "OK " if ok else "XX "
        if ok:
            correct += 1
        else:
            print(f"    [{mark}] {iid}: you said {sorted(given) or '[]'}; "
                  f"expected to include {sorted(req)} "
                  f"(acceptable set: {sorted(allowed)})")
    print(f"  Exercise 3 (CIA): {correct}/{len(CIA_KEY)} correct")
    return correct, len(CIA_KEY)


def grade_ex4(data):
    ans = data.get("exercise4_controls", {})
    if not isinstance(ans, dict):
        print("  Exercise 4: missing or malformed; skipping.")
        return 0, len(CTRL_KEY)
    correct = 0
    for cid, (etype, ecat) in CTRL_KEY.items():
        row = ans.get(cid, {})
        gt, gc = norm(row.get("type")), norm(row.get("category"))
        ok = (gt == etype and gc == ecat)
        if ok:
            correct += 1
        else:
            print(f"    [XX ] {cid}: you said ({gt}, {gc}); "
                  f"expected ({etype}, {ecat})")
    print(f"  Exercise 4 (controls): {correct}/{len(CTRL_KEY)} correct")
    return correct, len(CTRL_KEY)


def note_open(data):
    present = []
    for key, label in (("exercise1_assets", "1 (asset inventory)"),
                       ("exercise2_threat_map", "2 (threat map)"),
                       ("exercise5_defense_in_depth", "5 (defense-in-depth)"),
                       ("exercise6_threat_model", "6 (threat model)")):
        if data.get(key):
            present.append(label)
    print("  Exercises " + ", ".join(present) if present else
          "  No open-ended exercises filled in")
    print("    -> judgement-based: compare your answers with the model "
          "responses in README.md.")


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        print(f"[!] File not found: {sys.argv[1]}")
        return 2
    except json.JSONDecodeError as exc:
        print(f"[!] Not valid JSON: {exc}")
        return 2

    print("=== Anatomy of Cybersecurity - graded results ===\n")
    c3, t3 = grade_ex3(data)
    print()
    c4, t4 = grade_ex4(data)
    print()
    note_open(data)
    print()
    total, possible = c3 + c4, t3 + t4
    print(f"Auto-graded score: {total}/{possible} "
          f"({round(100 * total / possible)}%) on Exercises 3 and 4.")
    print("Exercises 1, 2, 5, 6 are graded by comparison with README.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

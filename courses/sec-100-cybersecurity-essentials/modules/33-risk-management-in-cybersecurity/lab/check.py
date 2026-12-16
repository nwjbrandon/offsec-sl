#!/usr/bin/env python3
"""
check.py - offline grader for the SEC-100 Module 33 risk-management lab.

It reads your answers from submission.json (copy submission.template.json and
fill it in) and grades four things, matching lab exercises 2-5:

  1. ale        - your SLE and ALE for each quantitative scenario (Exercise 3)
  2. ratings    - your Likelihood, Impact and rating for each qualitative risk (Exercise 2)
  3. priority   - the single highest-priority risk in the register (Exercise 5)
  4. treatments - your mitigate/transfer/avoid/accept call for each risk (Exercise 4)

The quantitative maths (SLE, ALE) is graded OBJECTIVELY: the script recomputes
SLE = AV x EF and ALE = SLE x ARO straight from data/quantitative.json and
checks yours against that. The ratings are graded two ways - your rating must be
the correct band for your own Likelihood x Impact (so you learn the matrix), AND
your Likelihood/Impact pairs must match the values the rubric points to. The
priority answer and the treatment decisions are graded against stored SHA-256
hashes, so the answers are NOT sitting in this file - you have to work them out.
Worked solutions live in ../answers/ once you want to check your reasoning.

Run:  python3 check.py
Everything is Python standard library; nothing to install; fully offline.
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

# SHA-256 of the canonical answers (compact JSON, sorted keys). These let the
# script say pass/fail without revealing the answer.
RATINGS_LI_HASH = "d38e182f77617b6948504cf2e6b77e5acaccbb5302a6166e3530afea9c39b343"
PRIORITY_HASH = "2c131e8a90f0b02ec1b2df799e6f28f9c630cae14559252b25effdadcb6f1c8f"
TREATMENT_HASH = "4d4064e3075c58f4d7ab8a2c8e180958461c8351dd655965f7eb33c645446c3c"

TREATMENT_TOKENS = {"mitigate", "transfer", "avoid", "accept"}


def _hash(obj):
    return hashlib.sha256(
        json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    ).hexdigest()


def load_json(path):
    with open(path) as fh:
        return json.load(fh)


def band(score):
    """Map a Likelihood x Impact score to its rating band."""
    if score <= 5:
        return "Low"
    if score <= 10:
        return "Medium"
    if score <= 15:
        return "High"
    return "Critical"


def grade():
    quant = load_json(os.path.join(DATA, "quantitative.json"))["scenarios"]
    risks = load_json(os.path.join(DATA, "threats.json"))["risks"]
    risk_ids = sorted(r["risk_id"] for r in risks)

    sub_path = os.path.join(HERE, "submission.json")
    if not os.path.exists(sub_path):
        print("[!] submission.json not found.")
        print("    Copy submission.template.json to submission.json and fill it in.")
        return 2
    sub = load_json(sub_path)

    passed = 0
    total = 4

    # --- 1. Quantitative SLE / ALE (objective) --------------------------
    got_ale = sub.get("ale", {})
    wrong = []
    for sc in quant:
        sid = sc["scenario_id"]
        want_sle = round(sc["asset_value_usd"] * sc["exposure_factor"], 2)
        want_ale = round(want_sle * sc["aro"], 2)
        entry = got_ale.get(sid, {})
        try:
            ok_sle = abs(float(entry.get("sle")) - want_sle) < 1.0
            ok_ale = abs(float(entry.get("ale")) - want_ale) < 1.0
        except (TypeError, ValueError):
            ok_sle = ok_ale = False
        if not ok_sle:
            wrong.append(f"{sid}: SLE you said {entry.get('sle')!r}")
        if not ok_ale:
            wrong.append(f"{sid}: ALE you said {entry.get('ale')!r}")
    if not wrong and sorted(got_ale) == sorted(s["scenario_id"] for s in quant):
        print("[1/4] Quantitative SLE / ALE ...... PASS")
        passed += 1
    else:
        print("[1/4] Quantitative SLE / ALE ...... FAIL")
        for w in wrong:
            print("        - " + w)
        if not wrong:
            print("        - missing or extra scenarios in 'ale'")

    # --- 2. Qualitative ratings -----------------------------------------
    got_ratings = sub.get("ratings", {})
    li_map = {}
    rating_consistent = True
    detail = []
    for rid in risk_ids:
        e = got_ratings.get(rid, {})
        try:
            li = int(e.get("likelihood"))
            ii = int(e.get("impact"))
        except (TypeError, ValueError):
            rating_consistent = False
            detail.append(f"{rid}: likelihood/impact must be integers 1-5")
            continue
        li_map[rid] = [li, ii]
        want_rating = band(li * ii)
        if str(e.get("rating", "")).strip().title() != want_rating:
            rating_consistent = False
            detail.append(
                f"{rid}: rating {e.get('rating')!r} is not the band for {li}x{ii}={li*ii}"
            )
    have_all = sorted(got_ratings) == risk_ids
    li_ok = _hash(li_map) == RATINGS_LI_HASH
    if have_all and rating_consistent and li_ok:
        print("[2/4] Qualitative ratings ......... PASS")
        passed += 1
    else:
        print("[2/4] Qualitative ratings ......... FAIL")
        if not have_all:
            print("        - 'ratings' must cover exactly " + str(risk_ids))
        for d in detail:
            print("        - " + d)
        if have_all and rating_consistent and not li_ok:
            print("        - your ratings are self-consistent, but at least one")
            print("          Likelihood/Impact score does not match the rubric facts")

    # --- 3. Highest-priority risk ---------------------------------------
    pri = sub.get("highest_priority_risk")
    if pri in risk_ids and _hash(pri) == PRIORITY_HASH:
        print("[3/4] Highest-priority risk ....... PASS")
        passed += 1
    else:
        print("[3/4] Highest-priority risk ....... FAIL")
        print("        - name the single risk id with the highest risk score")

    # --- 4. Treatment decisions -----------------------------------------
    got_tr = sub.get("treatments", {})
    bad = [f"{k}={v!r}" for k, v in got_tr.items() if v not in TREATMENT_TOKENS]
    if sorted(got_tr) != risk_ids:
        print("[4/4] Treatment decisions ......... FAIL")
        print("        - 'treatments' must cover exactly " + str(risk_ids))
    elif bad:
        print("[4/4] Treatment decisions ......... FAIL")
        print("        - allowed values: " + ", ".join(sorted(TREATMENT_TOKENS)))
        for b in bad:
            print("        - " + b)
    elif _hash(dict(got_tr)) == TREATMENT_HASH:
        print("[4/4] Treatment decisions ......... PASS")
        passed += 1
    else:
        print("[4/4] Treatment decisions ......... FAIL")
        print("        - at least one treatment is not the best call for its risk")

    print(f"\nScore: {passed}/{total}")
    if passed == total:
        print("All checks passed. Now write the leadership brief in Exercise 6.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(grade())

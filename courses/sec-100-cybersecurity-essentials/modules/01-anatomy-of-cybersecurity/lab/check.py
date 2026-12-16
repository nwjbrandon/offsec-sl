#!/usr/bin/env python3
"""Completeness checker for the Anatomy of Cybersecurity lab.

This script does NOT tell you whether your answers are *correct* - that would
give the game away. It checks that your answers file is *complete and well-formed*:
every exercise is present, every incident and control is classified, and the
values you used come from the allowed vocabulary (so it catches typos and blanks).

Usage:
    python3 check.py my-answers.json

Start from answers-template.json:
    cp answers-template.json my-answers.json
    # edit my-answers.json, then run the checker

Stdlib only. Safe to run isolated:  python3 -I check.py my-answers.json
"""
import json
import sys

CIA = {"confidentiality", "integrity", "availability",
       "authenticity", "non-repudiation"}
CTRL_TYPE = {"preventive", "detective", "corrective"}
CTRL_CATEGORY = {"administrative", "technical", "physical"}
LIKELIHOOD = IMPACT = RISK = {"low", "medium", "high"}

INCIDENT_IDS = [f"I{i}" for i in range(1, 11)]
CONTROL_IDS = [f"C{i}" for i in range(1, 9)]


def fail(msg, problems):
    problems.append(msg)


def norm(v):
    return v.strip().lower() if isinstance(v, str) else v


def check(data):
    problems = []

    # Exercise 1: asset inventory (at least 6 distinct assets)
    assets = data.get("exercise1_assets")
    if not isinstance(assets, list):
        fail("exercise1_assets: must be a list of asset names.", problems)
    else:
        distinct = {norm(a) for a in assets if isinstance(a, str) and a.strip()}
        if len(distinct) < 6:
            fail(f"exercise1_assets: list at least 6 distinct assets "
                 f"(found {len(distinct)}).", problems)

    # Exercise 2: threat map (>=5 rows, each with the four columns filled)
    tmap = data.get("exercise2_threat_map")
    if not isinstance(tmap, list):
        fail("exercise2_threat_map: must be a list of rows.", problems)
    else:
        filled = 0
        for i, row in enumerate(tmap, 1):
            if not isinstance(row, dict):
                fail(f"exercise2_threat_map row {i}: must be an object.", problems)
                continue
            missing = [k for k in ("asset", "threat", "vulnerability", "control")
                       if not str(row.get(k, "")).strip()]
            if missing:
                fail(f"exercise2_threat_map row {i}: empty field(s): "
                     f"{', '.join(missing)}.", problems)
            else:
                filled += 1
        if filled < 5:
            fail(f"exercise2_threat_map: need at least 5 fully-filled rows "
                 f"(found {filled}).", problems)

    # Exercise 3: CIA classification of all 10 incidents
    cia = data.get("exercise3_cia")
    if not isinstance(cia, dict):
        fail("exercise3_cia: must be an object mapping I1..I10 to a list "
             "of CIA properties.", problems)
    else:
        for iid in INCIDENT_IDS:
            val = cia.get(iid)
            if not isinstance(val, list) or not val:
                fail(f"exercise3_cia[{iid}]: give a non-empty list of properties.",
                     problems)
                continue
            bad = [v for v in val if norm(v) not in CIA]
            if bad:
                fail(f"exercise3_cia[{iid}]: not valid CIA properties: {bad}. "
                     f"Allowed: {sorted(CIA)}.", problems)
        extra = [k for k in cia if k not in INCIDENT_IDS]
        if extra:
            fail(f"exercise3_cia: unexpected keys {extra}.", problems)

    # Exercise 4: control classification of all 8 controls
    ctrls = data.get("exercise4_controls")
    if not isinstance(ctrls, dict):
        fail("exercise4_controls: must be an object mapping C1..C8 to "
             "{type, category}.", problems)
    else:
        for cid in CONTROL_IDS:
            val = ctrls.get(cid)
            if not isinstance(val, dict):
                fail(f"exercise4_controls[{cid}]: give an object with "
                     f"'type' and 'category'.", problems)
                continue
            t, c = norm(val.get("type")), norm(val.get("category"))
            if t not in CTRL_TYPE:
                fail(f"exercise4_controls[{cid}].type = {val.get('type')!r} "
                     f"invalid. Allowed: {sorted(CTRL_TYPE)}.", problems)
            if c not in CTRL_CATEGORY:
                fail(f"exercise4_controls[{cid}].category = {val.get('category')!r} "
                     f"invalid. Allowed: {sorted(CTRL_CATEGORY)}.", problems)

    # Exercise 5: defense-in-depth layering for one chosen asset (>=4 layers)
    did = data.get("exercise5_defense_in_depth")
    if not isinstance(did, dict):
        fail("exercise5_defense_in_depth: must be an object with 'asset' "
             "and 'layers'.", problems)
    else:
        if not str(did.get("asset", "")).strip():
            fail("exercise5_defense_in_depth.asset: name the asset you are "
                 "protecting.", problems)
        layers = did.get("layers")
        if not isinstance(layers, list) or \
                len([l for l in layers if str(l).strip()]) < 4:
            fail("exercise5_defense_in_depth.layers: list at least 4 "
                 "independent layers.", problems)

    # Exercise 6: threat model (>=3 rows with all fields; vocab-checked)
    tm = data.get("exercise6_threat_model")
    if not isinstance(tm, list):
        fail("exercise6_threat_model: must be a list of rows.", problems)
    else:
        good = 0
        for i, row in enumerate(tm, 1):
            if not isinstance(row, dict):
                fail(f"exercise6_threat_model row {i}: must be an object.", problems)
                continue
            text_fields = ("asset", "threat", "vulnerability", "control")
            empty = [k for k in text_fields if not str(row.get(k, "")).strip()]
            if empty:
                fail(f"exercise6_threat_model row {i}: empty field(s): "
                     f"{', '.join(empty)}.", problems)
                continue
            ok = True
            for k, allowed in (("likelihood", LIKELIHOOD), ("impact", IMPACT),
                               ("risk", RISK)):
                if norm(row.get(k)) not in allowed:
                    fail(f"exercise6_threat_model row {i}.{k} = {row.get(k)!r} "
                         f"invalid. Allowed: {sorted(allowed)}.", problems)
                    ok = False
            if norm(row.get("control_type")) not in CTRL_TYPE:
                fail(f"exercise6_threat_model row {i}.control_type invalid.", problems)
                ok = False
            if norm(row.get("control_category")) not in CTRL_CATEGORY:
                fail(f"exercise6_threat_model row {i}.control_category invalid.",
                     problems)
                ok = False
            if ok:
                good += 1
        if good < 3:
            fail(f"exercise6_threat_model: need at least 3 complete rows "
                 f"(found {good}).", problems)
        # risk ordering sanity: should be sorted high -> low by risk
        order = {"high": 3, "medium": 2, "low": 1}
        risks = [order.get(norm(r.get("risk"))) for r in tm
                 if isinstance(r, dict) and norm(r.get("risk")) in order]
        if risks and risks != sorted(risks, reverse=True):
            fail("exercise6_threat_model: rows should be sorted from highest "
                 "risk to lowest.", problems)

    return problems


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        print(f"[!] File not found: {sys.argv[1]}")
        print("    Try:  cp answers-template.json my-answers.json")
        return 2
    except json.JSONDecodeError as exc:
        print(f"[!] {sys.argv[1]} is not valid JSON: {exc}")
        return 2

    problems = check(data)
    if problems:
        print(f"[FAIL] {len(problems)} issue(s) found:\n")
        for p in problems:
            print(f"  - {p}")
        print("\nFix these and run again. (This checks completeness, not "
              "correctness - compare with answers/ when you are done.)")
        return 1

    print("[PASS] Your answers file is complete and well-formed.")
    print("All six exercises are filled in with valid vocabulary.")
    print("Now compare your reasoning against answers/README.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

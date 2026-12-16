#!/usr/bin/env python3
"""
audit.py -- a tiny configuration/compliance auditor for Exercise 2.

This is the "configuration auditing / benchmark" technique in miniature. It reads
a key/value config file (here, an sshd_config) and a machine-readable checklist of
controls (CIS-style), then reports PASS / FAIL for each control with its rationale.
That is exactly what tools like CIS-CAT, OpenSCAP, Lynis or InSpec do at scale.

Stdlib only; no network. Usage:

    python3 -I audit.py sshd_config.sample cis_ssh_checklist.json

The function run_audit() returns structured results so check.py can reuse it as
ground truth -- you cannot "fail the grader but pass the audit".
"""
from __future__ import annotations

import json
import sys


def parse_config(path: str) -> dict:
    """Parse a simple 'Directive value' config (last value wins). Lowercases keys."""
    settings: dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key, value = parts[0].strip().lower(), parts[1].strip()
            settings[key] = value
    return settings


def _as_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def evaluate(control: dict, settings: dict) -> tuple[str, str]:
    """Return (status, observed) for one control. status in {PASS, FAIL}."""
    directive = control["directive"].lower()
    present = directive in settings
    observed = settings.get(directive, f"(absent -> default {control['default_if_absent']})")
    actual = settings.get(directive, control["default_if_absent"])
    predicate = control["predicate"]
    expected = control["expected"]

    if predicate == "equals":
        ok = str(actual).lower() == str(expected).lower()
    elif predicate == "in":
        ok = str(actual).upper() in [str(x).upper() for x in expected]
    elif predicate == "max":
        n = _as_int(actual)
        ok = n is not None and n <= int(expected)
    elif predicate == "min":
        n = _as_int(actual)
        ok = n is not None and n >= int(expected)
    elif predicate == "range":
        n = _as_int(actual)
        lo, hi = int(expected[0]), int(expected[1])
        ok = n is not None and lo <= n <= hi
    else:
        raise ValueError(f"unknown predicate: {predicate!r}")

    status = "PASS" if ok else "FAIL"
    if not present:
        observed = f"(absent) default={control['default_if_absent']}"
    return status, observed


def run_audit(config_path: str, checklist_path: str) -> list[dict]:
    """Return a list of per-control result dicts."""
    settings = parse_config(config_path)
    with open(checklist_path, "r", encoding="utf-8") as fh:
        checklist = json.load(fh)
    results = []
    for control in checklist["controls"]:
        status, observed = evaluate(control, settings)
        results.append(
            {
                "id": control["id"],
                "title": control["title"],
                "severity": control["severity"],
                "status": status,
                "observed": observed,
                "expected": control["expected"],
                "predicate": control["predicate"],
                "rationale": control["rationale"],
            }
        )
    return results


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(f"usage: {argv[0]} <config_file> <checklist.json>", file=sys.stderr)
        return 2
    results = run_audit(argv[1], argv[2])

    width = max(len(r["id"]) for r in results)
    fails = [r for r in results if r["status"] == "FAIL"]

    print(f"Audit of {argv[1]} against {argv[2]}")
    print("=" * 72)
    for r in results:
        mark = "PASS" if r["status"] == "PASS" else "FAIL"
        print(f"[{mark}] {r['id']:<{width}}  ({r['severity']:<6}) {r['title']}")
        if r["status"] == "FAIL":
            print(f"        observed: {r['observed']}   expected ({r['predicate']}): {r['expected']}")
            print(f"        why     : {r['rationale']}")
    print("=" * 72)
    print(f"{len(results)} controls checked -- {len(results) - len(fails)} PASS, {len(fails)} FAIL")
    if fails:
        order = {"high": 0, "medium": 1, "low": 2}
        ranked = sorted(fails, key=lambda r: order.get(r["severity"], 9))
        print("Failing controls (worst severity first): " + ", ".join(r["id"] for r in ranked))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

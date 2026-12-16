#!/usr/bin/env python3
"""
check.py -- self-checker for SEC-100 Module 38 (Introduction to Assurance Testing).

Create a file called findings.txt in this directory and record what you work out as
you go. The checker reads ONLY ./findings.txt (and, for Exercise 2, re-runs the
provided auditor as ground truth). It makes NO network calls and never tells you
HOW to reach an answer.

Expected lines in findings.txt (order does not matter; extra text is fine):

  Ex1 crash: <hex bytes of a crashing input>
  Ex1 marker: SEC100{...}

  Ex2 fails: CIS-SSH-01 CIS-SSH-02 ...        (the controls that FAIL the audit)

  Ex3 TP: F01 F03 ...                          (true positives)
  Ex3 FP: F02 F04 ...                          (false positives)

  Ex4 W1: <technique>                          (one line per weakness W1..W8)
  Ex4 W2: <technique>
  ... through W8

Run:   python3 -I check.py
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # so `import parser` / `import audit` work under -I
FINDINGS = os.path.join(HERE, "findings.txt")

import audit   # noqa: E402  (provided auditor; used as ground truth for Ex2)
import parser  # noqa: E402  (the fuzz target; used to confirm the Ex1 crash)


def load() -> str:
    if not os.path.exists(FINDINGS):
        print(f"[!] {FINDINGS} not found. Create it and record your findings.")
        sys.exit(1)
    with open(FINDINGS, "r", encoding="utf-8") as fh:
        return fh.read()


def ids(pattern: str, text: str) -> set[str]:
    return set(m.group(0).upper() for m in re.finditer(pattern, text, re.I))


# ---- Exercise 1: did you actually find a crashing input? -------------------
def check_ex1_crash(text: str) -> bool:
    m = re.search(r"ex1\s*crash\s*:\s*([0-9a-fA-F]+)", text, re.I)
    if not m:
        return False
    hexstr = m.group(1)
    if len(hexstr) % 2 != 0:
        return False
    try:
        data = bytes.fromhex(hexstr)
    except ValueError:
        return False
    # The input must genuinely crash the parser (unhandled exception).
    try:
        parser.parse_measurements(data)
        return False  # it returned cleanly -> not a crashing input
    except Exception:
        return True


def check_ex1_marker(text: str) -> bool:
    return "SEC100{fuzz_found_the_div_by_zero}" in text


# ---- Exercise 2: did you report the right failing controls? ----------------
def check_ex2(text: str) -> bool:
    results = audit.run_audit(
        os.path.join(HERE, "sshd_config.sample"),
        os.path.join(HERE, "cis_ssh_checklist.json"),
    )
    truth_fail = {r["id"].upper() for r in results if r["status"] == "FAIL"}
    reported = ids(r"CIS-SSH-\d{2}", text)
    return reported == truth_fail


# ---- Exercise 3: did you split true vs false positives correctly? ----------
TRUTH_TP = {"F01", "F03", "F05", "F07"}
TRUTH_FP = {"F02", "F04", "F06", "F08"}


def _section(label: str, text: str) -> set[str]:
    # grab F-ids on the same line as 'Ex3 TP:' / 'Ex3 FP:'
    out: set[str] = set()
    for line in text.splitlines():
        if re.search(rf"ex3\s*{label}\s*:", line, re.I):
            out |= ids(r"F\d{2}", line)
    return out


def check_ex3(text: str) -> bool:
    return _section("TP", text) == TRUTH_TP and _section("FP", text) == TRUTH_FP


# ---- Exercise 4: did you map each weakness to the right technique? ---------
EX4_KEYS = {
    "W1": [r"fuzz"],
    "W2": [r"config", r"complian", r"benchmark", r"cis", r"hardening", r"audit"],
    "W3": [r"\bsca\b", r"software composition", r"dependenc", r"component analysis"],
    "W4": [r"code review", r"manual review", r"source review"],
    "W5": [r"\bdast\b", r"dynamic", r"black.?box", r"penetration", r"pentest"],
    "W6": [r"soc\s*2", r"attestation"],
    "W7": [r"\biast\b", r"interactive application"],
    "W8": [r"formal verif", r"formal method", r"proof", r"model check"],
}


def check_ex4(text: str) -> tuple[bool, list[str]]:
    missed = []
    for w, keys in EX4_KEYS.items():
        line_match = ""
        for line in text.splitlines():
            if re.search(rf"ex4\s*{w}\b", line, re.I):
                line_match = line
                break
        ok = bool(line_match) and any(re.search(k, line_match, re.I) for k in keys)
        if not ok:
            missed.append(w)
    return (not missed), missed


def main() -> int:
    text = load()
    results = []

    results.append(("Ex1  fuzzing: found a genuine crashing input",
                    check_ex1_crash(text),
                    "run fuzz_harness.py; paste the crashing input as 'Ex1 crash: <hex>'"))
    results.append(("Ex1  fuzzing: recovered the crash marker",
                    check_ex1_marker(text),
                    "the harness prints SEC100{...} on the crash; record it"))
    results.append(("Ex2  config audit: correct failing controls",
                    check_ex2(text),
                    "run audit.py; list exactly the FAIL control IDs as 'Ex2 fails: ...'"))
    results.append(("Ex3  triage: correct true/false positive split",
                    check_ex3(text),
                    "record 'Ex3 TP: ...' and 'Ex3 FP: ...' with the right F-ids"))
    ex4_ok, ex4_missed = check_ex4(text)
    results.append(("Ex4  mapping: right technique per weakness",
                    ex4_ok,
                    "one line 'Ex4 W#: <technique>' each; missing/wrong: " + (", ".join(ex4_missed) or "none")))

    passed = 0
    print("SEC-100 Module 38 -- self-check")
    print("=" * 60)
    for name, ok, hint in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        if not ok:
            print(f"        hint: {hint}")
        passed += 1 if ok else 0
    print("=" * 60)
    print(f"{passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

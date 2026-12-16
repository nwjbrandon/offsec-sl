#!/usr/bin/env python3
"""SEC-100 Module 17 answer checker (Python standard library only).

Grades the penetration-testing-process lab:
  * Exercise 1 — phase ordering (phase_A..phase_H in answers.txt)
  * Exercise 2 — finding severities (sev_rf1..sev_rf6 in answers.txt)
  * Exercise 3 — scope / authorization multiple choice (scope_q1, scope_q2)
  * Exercise 4 — the finding write-up file  (finding-writeup.md: all sections present)
  * Exercise 5 — the executive summary file (exec-summary.txt: reasonable length)

It does NOT contain the lab walkthrough -- just the grading. The answers README
has the worked reasoning.

Usage:
    python3 check.py              # grade ./answers.txt (+ the two files)
    python3 check.py myfile.txt   # grade a different answer file

Run with -I for isolation if you like:  python3 -I check.py
"""
import os
import re
import sys


def parse(path):
    """Parse a 'key = value' answer file, ignoring comments and blanks."""
    answers = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, val = line.partition("=")
                answers[key.strip()] = val.strip()
    except FileNotFoundError:
        print(f"[!] Answer file not found: {path}")
        sys.exit(2)
    return answers


# --- normalizers -------------------------------------------------------------
def as_int(v):
    try:
        return int(v.strip())
    except (ValueError, AttributeError):
        return None


def as_upper(v):
    return v.strip().upper()


def as_sev(v):
    s = v.strip().lower()
    if s in ("info", "informational", "none", "info/none", "none/info"):
        return "informational"
    return s


# key -> (normalizer, expected, human prompt)
CHECKS = {
    # Exercise 1 -- phase ordering
    "phase_A": (as_int, 6, "escalate web service account to root -> Post-exploitation"),
    "phase_B": (as_int, 1, "sign authorization, agree window/scope -> Pre-engagement"),
    "phase_C": (as_int, 3, "Nmap port/service scan of in-scope hosts -> Scanning & enumeration"),
    "phase_D": (as_int, 7, "deliver report & brief the client -> Reporting"),
    "phase_E": (as_int, 5, "use confirmed SQLi to extract one record -> Exploitation"),
    "phase_F": (as_int, 2, "gather public DNS records & employee names -> Reconnaissance"),
    "phase_G": (as_int, 4, "match Apache version to known CVEs -> Vulnerability analysis"),
    "phase_H": (as_int, 8, "re-test the fixes the client applied -> Remediation & retest"),
    # Exercise 2 -- severities
    "sev_rf1": (as_sev, "critical",      "RF-1 unauth SQLi dumping customer PII"),
    "sev_rf2": (as_sev, "high",          "RF-2 login/session over cleartext HTTP"),
    "sev_rf3": (as_sev, "medium",        "RF-3 reflected XSS (needs victim click)"),
    "sev_rf4": (as_sev, "low",           "RF-4 missing security headers"),
    "sev_rf5": (as_sev, "informational", "RF-5 server version banner"),
    "sev_rf6": (as_sev, "medium",        "RF-6 no account lockout / brute-force"),
    # Exercise 3 -- scope / authorization multiple choice
    "scope_q1": (as_upper, "C", "the authorization problem with www.northwind.example"),
    "scope_q2": (as_upper, "C", "the correct action to take"),
}

KV_EXERCISES = [
    ("Exercise 1 - phase ordering",
     ["phase_A", "phase_B", "phase_C", "phase_D", "phase_E", "phase_F", "phase_G", "phase_H"]),
    ("Exercise 2 - finding severities",
     ["sev_rf1", "sev_rf2", "sev_rf3", "sev_rf4", "sev_rf5", "sev_rf6"]),
    ("Exercise 3 - scope / authorization",
     ["scope_q1", "scope_q2"]),
]


# --- file-based checks (Exercises 4 and 5) -----------------------------------
WRITEUP_FILE = "finding-writeup.md"
EXEC_FILE = "exec-summary.txt"

# section label -> regex that must appear in the write-up (case-insensitive)
REQUIRED_SECTIONS = {
    "Title":        r"title",
    "Severity":     r"severity",
    "Affected":     r"affected",
    "Description":  r"description",
    "Impact":       r"impact",
    "Reproduction": r"reproduc|steps to",
    "Remediation":  r"remediation|fix|recommendation",
}
EXEC_MIN_WORDS = 60


def check_writeup(base_dir):
    """Exercise 4: the finding write-up must exist and contain every section."""
    path = os.path.join(base_dir, WRITEUP_FILE)
    if not os.path.isfile(path):
        return False, f"{WRITEUP_FILE} not found -- create it from report-template.md"
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    low = text.lower()
    missing = [name for name, pat in REQUIRED_SECTIONS.items()
               if not re.search(pat, low)]
    if missing:
        return False, f"{WRITEUP_FILE} is missing section(s): {', '.join(missing)}"
    if len(text.split()) < 50:
        return False, f"{WRITEUP_FILE} looks too short -- fill in each section"
    # light topic sanity: RF-1 is a Critical SQL injection
    hints = []
    if "sql" not in low:
        hints.append("should describe the SQL injection")
    if "critical" not in low:
        hints.append("RF-1's severity should be Critical")
    if hints:
        return False, f"{WRITEUP_FILE}: {'; '.join(hints)}"
    return True, f"{WRITEUP_FILE} contains all required sections"


def check_exec(base_dir):
    """Exercise 5: the executive summary must exist and be of reasonable length."""
    path = os.path.join(base_dir, EXEC_FILE)
    if not os.path.isfile(path):
        return False, f"{EXEC_FILE} not found -- write your executive summary there"
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    words = text.split()
    if len(words) < EXEC_MIN_WORDS:
        return (False,
                f"{EXEC_FILE} is only {len(words)} words; aim for >= {EXEC_MIN_WORDS} "
                "(scope + dates, overall risk, counts by severity, top issue in business terms)")
    return True, f"{EXEC_FILE} present ({len(words)} words)"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "answers.txt"
    base_dir = os.path.dirname(os.path.abspath(path)) or "."
    answers = parse(path)

    total = 0
    correct = 0

    for title, keys in KV_EXERCISES:
        print(f"\n== {title} ==")
        for key in keys:
            norm, expected, prompt = CHECKS[key]
            total += 1
            raw = answers.get(key, "")
            if not raw:
                print(f"  [ ] {key:10s} not attempted ({prompt})")
                continue
            got = norm(raw)
            if got == expected:
                correct += 1
                print(f"  [OK] {key:10s} {prompt}")
            else:
                print(f"  [X ] {key:10s} wrong ({prompt}) -- you wrote: {raw!r}")

    print("\n== Exercise 4 - finding write-up ==")
    total += 1
    ok, msg = check_writeup(base_dir)
    if ok:
        correct += 1
        print(f"  [OK] {msg}")
    else:
        print(f"  [X ] {msg}")

    print("\n== Exercise 5 - executive summary ==")
    total += 1
    ok, msg = check_exec(base_dir)
    if ok:
        correct += 1
        print(f"  [OK] {msg}")
    else:
        print(f"  [X ] {msg}")

    print(f"\nScore: {correct}/{total} correct.")
    if correct == total:
        print("All checks pass. You can sequence an engagement, triage findings by")
        print("severity, catch a scope problem, and produce report-ready writing. Nice work.")
        return 0
    print("Keep going -- re-read content.md, scope.md, findings.md and cvss.md for the open items.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

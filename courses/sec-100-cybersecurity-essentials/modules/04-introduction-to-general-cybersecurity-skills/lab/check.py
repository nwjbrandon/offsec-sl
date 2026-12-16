#!/usr/bin/env python3
"""Optional self-checker for SEC-100 Module 04 lab.

Standard library only. Run it from your working directory:

    python3 check.py

It verifies that you have completed the lab's measurable success conditions:
  1. notebook.md exists and still contains the expected section headings.
  2. notebook.md has no leftover placeholders (TODO or <...>).
  3. evidence_status.txt exists and contains the HTTP status 200 from Exercise 4.

It does NOT give away any answers -- it only reports pass/fail.
"""
import re
import sys
from pathlib import Path

NOTEBOOK = Path("notebook.md")
EVIDENCE = Path("evidence_status.txt")

REQUIRED_SECTIONS = [
    "## Environment",
    "## Exercise 2",
    "## Exercise 3",
    "## Exercise 4",
    "## Reflection",
]

# Placeholders that must be replaced before the notebook counts as complete.
PLACEHOLDER_RE = re.compile(r"\bTODO\b|<[^>\n]+>")


def ok(msg):
    print(f"[PASS] {msg}")


def fail(msg):
    print(f"[FAIL] {msg}")


def main():
    passed = True

    # Check 1: notebook exists with required sections.
    if not NOTEBOOK.exists():
        fail("notebook.md not found. Copy notebook-template.md to notebook.md and fill it in.")
        print("\nResult: NOT COMPLETE")
        return 1

    text = NOTEBOOK.read_text(encoding="utf-8", errors="replace")
    missing = [s for s in REQUIRED_SECTIONS if s not in text]
    if missing:
        passed = False
        fail(f"notebook.md is missing required section(s): {', '.join(missing)}")
    else:
        ok("notebook.md contains all required sections.")

    # Check 2: no leftover placeholders.
    leftovers = PLACEHOLDER_RE.findall(text)
    if leftovers:
        passed = False
        fail(f"notebook.md still has {len(leftovers)} unfilled placeholder(s) "
             f"(e.g. {leftovers[0]!r}). Replace every TODO and <...>.")
    else:
        ok("notebook.md has no leftover placeholders.")

    # Check 3: evidence_status.txt contains 200.
    if not EVIDENCE.exists():
        passed = False
        fail("evidence_status.txt not found. Save the HTTP status from Exercise 4 into it.")
    elif EVIDENCE.read_text(encoding="utf-8", errors="replace").strip() == "200":
        ok("evidence_status.txt contains 200 (Exercise 4 verified).")
    else:
        passed = False
        fail("evidence_status.txt does not contain exactly 200.")

    print()
    if passed:
        print("Result: ALL CHECKS PASSED -- lab complete.")
        return 0
    print("Result: NOT COMPLETE -- see [FAIL] lines above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

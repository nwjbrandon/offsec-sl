#!/usr/bin/env python3
"""
SEC-100 Module 36 - lab progress checker and marker recovery.

Runs the harness against YOUR edited solution.py. Each group you fix unlocks
one fragment of the marker. When all four groups pass, the full marker is
assembled and printed - that marker is your proof of completion.

This does not fix anything for you; it only grades solution.py.

Usage:
    python3 -I check.py

Offline and local - it imports your code and runs in-memory tests only.
"""
import os
import sys

# Isolated mode (python3 -I) drops the script directory from sys.path; add it
# back so `import harness` (and its `import solution`) resolve locally.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402

# Each group contributes one fragment. The fragments only mean anything when
# ALL four groups pass - partial credit reveals partial nonsense on purpose.
FRAGMENTS = {
    "path": "V4L",
    "sql": "1D4T",
    "xss": "3-1N",
    "qty": "PUT",
}
ORDER = ["path", "sql", "xss", "qty"]


def main():
    try:
        results = harness.run_all()
    except Exception as exc:  # noqa: BLE001
        print(f"[!] Could not run the harness: {exc}")
        print("    Is solution.py importable? Try: python3 -I harness.py")
        return 2

    print("Marker recovery - fixing each group unlocks one fragment")
    print("-" * 60)
    unlocked = []
    all_pass = True
    for key in ORDER:
        ok, title, _detail = results[key]
        if ok:
            unlocked.append(FRAGMENTS[key])
            print(f"  [UNLOCKED] {FRAGMENTS[key]:<6}  {title}")
        else:
            all_pass = False
            print(f"  [locked  ] ??????  {title}")
    print("-" * 60)

    if all_pass:
        marker = "SEC100{" + "".join(FRAGMENTS[k] for k in ORDER) + "}"
        print(f"All four groups pass. MARKER: {marker}")
        print("(Decodes to the one rule of this module: VALIDATE-INPUT.)")
        return 0

    print(f"{len(unlocked)}/{len(ORDER)} fragments unlocked. Keep going -")
    print("run  python3 -I harness.py  for the exact failure in each group.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

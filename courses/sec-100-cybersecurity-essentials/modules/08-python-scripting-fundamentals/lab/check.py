#!/usr/bin/env python3
"""Self-checker for SEC-100 Module 08 lab (standard library only).

Run it from the lab directory AFTER you have written your scripts:

    python3 check.py

For each exercise it runs the script you were asked to write and checks that
its output contains the expected marker. It does NOT reveal how to produce that
output -- it only reports pass/fail, so you still have to solve each exercise.

Expected script filenames (write these yourself; reference solutions live in
../answers/):

    count_lines.py      Exercise 2
    failed_logins.py    Exercise 3
    parse_events.py     Exercise 4
    decode.py           Exercise 5
    verify_hash.py      Exercise 6
    triage.py           Exercise 8 (run as: triage.py report)
"""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# (script, args, list-of-substrings-that-must-all-appear-in-stdout, exercise)
CHECKS = [
    ("count_lines.py", [], ["19"], "Exercise 2 (line count)"),
    ("failed_logins.py", [], ["198.51.100.23", "12"], "Exercise 3 (top offender)"),
    ("parse_events.py", [], ["5", "6"], "Exercise 4 (suspicious events)"),
    ("decode.py", [], ["SEC100{b64_payload_decoded}"], "Exercise 5 (decode)"),
    ("verify_hash.py", [], ["MATCH"], "Exercise 6 (hash verify)"),
    ("triage.py", ["report"], ["SEC100{23-12-backupsvc}"], "Exercise 8 (triage CLI)"),
]


def run_script(name, args):
    script = HERE / name
    if not script.exists():
        return None, f"{name} not found -- write it (see README Exercise)."
    try:
        # -I = isolated mode: ignore env vars and the script's own dir on sys.path.
        proc = subprocess.run(
            [sys.executable, "-I", str(script), *args],
            cwd=HERE,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        return None, f"{name} timed out (did it block on input or a network call?)."
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip().splitlines()
        tail = err[-1] if err else "no error text"
        return None, f"{name} exited with an error: {tail}"
    return proc.stdout, None


def main():
    passed = 0
    for name, args, needles, label in CHECKS:
        out, problem = run_script(name, args)
        if problem:
            print(f"[FAIL] {label}: {problem}")
            continue
        missing = [n for n in needles if n not in out]
        if missing:
            print(f"[FAIL] {label}: output did not contain {missing}.")
        else:
            print(f"[PASS] {label}")
            passed += 1

    print()
    total = len(CHECKS)
    if passed == total:
        print(f"Result: ALL {total} CHECKS PASSED -- lab complete.")
        return 0
    print(f"Result: {passed}/{total} passed -- see [FAIL] lines above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

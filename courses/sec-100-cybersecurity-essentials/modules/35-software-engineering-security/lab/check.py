#!/usr/bin/env python3
"""
check.py - offline grader for the SEC-100 Module 35 secure-code-review lab.

It grades five things, all offline with the standard library:

  1. cwe_map        - you mapped each planted vulnerability class to its CWE
  2. recovered_secret - you recovered the planted secret marker from app.py
  3. fixed code     - app/app_fixed.py scans clean AND keeps every function
  4. dependencies   - app/requirements_fixed.txt has no known-vulnerable pins
  5. security test  - test_security.py exists and passes (>= 1 test)

The CWE mapping and the marker are graded objectively against known values;
the scanner, dependency check and unit test are graded by actually running
them. Worked solutions are in ../answers/ once you want to check your work.

Run:  python3 check.py
"""

import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scan  # noqa: E402  (the lab's stdlib SAST scanner)
import depcheck  # noqa: E402  (the lab's stdlib SCA checker)

APP_DIR = os.path.join(HERE, "app")
FIXED_APP = os.path.join(APP_DIR, "app_fixed.py")
FIXED_REQ = os.path.join(APP_DIR, "requirements_fixed.txt")
ORIG_REQ = os.path.join(APP_DIR, "requirements.txt")
TEST_FILE = os.path.join(HERE, "test_security.py")

# The correct CWE for each planted vulnerability class.
WANT_CWE = {
    "sql_injection": 89,
    "command_injection": 78,
    "hardcoded_secret": 798,
    "weak_hash": 327,
    "code_injection": 95,
    "xss": 79,
    "insecure_deserialization": 502,
}

# The planted marker (a hardcoded secret) you must recover from app.py.
WANT_SECRET = "m35-lab-secret-7f3a9c21"

# Every function the fixed module must still provide.
WANT_FUNCS = {
    "get_user", "search_notes", "ping_host", "hash_password",
    "calculate", "greet", "load_session",
}


def _cwe_num(value):
    """Normalize 'CWE-89', 'cwe89', 89, '89' -> 89."""
    if isinstance(value, int):
        return value
    m = re.search(r"(\d+)", str(value))
    return int(m.group(1)) if m else None


def _func_names(path):
    import ast
    with open(path) as fh:
        tree = ast.parse(fh.read(), filename=path)
    return {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}


def grade():
    sub_path = os.path.join(HERE, "submission.json")
    if not os.path.exists(sub_path):
        print("[!] submission.json not found.")
        print("    Copy submission.template.json to submission.json and fill it in.")
        return 2
    with open(sub_path) as fh:
        sub = json.load(fh)

    passed = 0
    total = 5

    # --- 1. CWE mapping -------------------------------------------------
    got = sub.get("cwe_map", {})
    wrong = []
    for key, want in WANT_CWE.items():
        if _cwe_num(got.get(key)) != want:
            wrong.append(f"{key}: you said {got.get(key)!r}, expected CWE-{want}")
    if not wrong:
        print("[1/5] CWE mapping ............. PASS")
        passed += 1
    else:
        print("[1/5] CWE mapping ............. FAIL")
        for w in wrong:
            print("        - " + w)

    # --- 2. Recovered marker --------------------------------------------
    if str(sub.get("recovered_secret", "")).strip() == WANT_SECRET:
        print("[2/5] Recovered marker ........ PASS")
        passed += 1
    else:
        print("[2/5] Recovered marker ........ FAIL")
        print("        (find the planted secret literal in app/app.py)")

    # --- 3. Fixed code scans clean + keeps all functions ----------------
    if not os.path.exists(FIXED_APP):
        print("[3/5] Fixed code .............. FAIL  (app/app_fixed.py not found)")
    else:
        try:
            findings = scan.scan_file(FIXED_APP)
        except SyntaxError as e:
            findings = None
            print(f"[3/5] Fixed code .............. FAIL  (syntax error: {e})")
        if findings is not None:
            funcs = _func_names(FIXED_APP)
            missing = WANT_FUNCS - funcs
            if findings:
                print("[3/5] Fixed code .............. FAIL  (scanner still finds issues)")
                for f in findings:
                    print(f"        - line {f['line']} {f['rule']} {f['cwe']} {f['msg']}")
            elif missing:
                print("[3/5] Fixed code .............. FAIL")
                print(f"        - missing functions: {sorted(missing)}")
            else:
                print("[3/5] Fixed code .............. PASS")
                passed += 1

    # --- 4. Dependency check --------------------------------------------
    if not os.path.exists(FIXED_REQ):
        print("[4/5] Dependencies ............ FAIL  (app/requirements_fixed.txt not found)")
    else:
        orig = depcheck.check(ORIG_REQ) if os.path.exists(ORIG_REQ) else []
        fixed = depcheck.check(FIXED_REQ)
        if fixed:
            print("[4/5] Dependencies ............ FAIL  (still vulnerable pins)")
            for f in fixed:
                print(f"        - {f['package']}=={f['version']} {f['id']} -> >= {f['fixed_in']}")
        elif not orig:
            print("[4/5] Dependencies ............ FAIL")
            print("        - original requirements.txt flagged nothing; check depcheck")
        else:
            print("[4/5] Dependencies ............ PASS")
            passed += 1

    # --- 5. Security unit test ------------------------------------------
    if not os.path.exists(TEST_FILE):
        print("[5/5] Security test ........... FAIL  (test_security.py not found)")
    else:
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "-v", "test_security"],
            cwd=HERE, capture_output=True, text=True,
        )
        out = proc.stdout + proc.stderr
        m = re.search(r"Ran (\d+) test", out)
        ran = int(m.group(1)) if m else 0
        if proc.returncode == 0 and ran >= 1:
            print(f"[5/5] Security test ........... PASS  ({ran} test(s))")
            passed += 1
        else:
            print("[5/5] Security test ........... FAIL")
            for line in out.strip().splitlines()[-6:]:
                print("        " + line)

    print(f"\nScore: {passed}/{total}")
    if passed == total:
        print("All checks passed. Now finish the Exercise 7 write-up (threat model + review notes).")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(grade())

#!/usr/bin/env python3
"""
check.py -- self-checker for SEC-100 Module 22 (Offensive Cloud Fundamentals).

Create a file called findings.txt in this directory and paste into it what you
recover as you work the exercises: the three flags, and (for the IAM exercise)
the policy file name plus the two dangerous actions that form the privesc path.
Then run:

    python3 -I check.py

It confirms you reached each exercise's measurable success condition. It never
tells you HOW to get there. It makes no network calls and reads only
./findings.txt.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FINDINGS = os.path.join(HERE, "findings.txt")

CHECKS = [
    ("Ex2  public-bucket flag",
     lambda t: "SEC100{public_bucket_read_by_anyone}" in t,
     "read the object in the misconfigured public bucket with no credentials"),
    ("Ex3  secret-hunt flag",
     lambda t: "SEC100{hardcoded_key_in_source}" in t,
     "find the hard-coded credential left in storage / source"),
    ("Ex3  leaked access key",
     lambda t: "AKIAZ7EXAMPLE9QWERTY1" in t,
     "record the actual leaked AWS access key id you found"),
    ("Ex4  IAM privesc policy file",
     lambda t: "ci-deploy-role" in t,
     "name the policy file that contains the privilege-escalation path"),
    ("Ex4  IAM privesc actions",
     lambda t: re.search(r"passrole", t, re.I) and re.search(r"createpolicyversion", t, re.I),
     "name BOTH dangerous actions (iam:PassRole and iam:CreatePolicyVersion)"),
    ("Ex5  IMDS stolen-creds flag",
     lambda t: "SEC100{imds_creds_stolen_via_ssrf}" in t,
     "steal the metadata credentials through the SSRF app"),
]


def main():
    if not os.path.exists(FINDINGS):
        print("No findings.txt found in this directory.")
        print("Create it and paste in your flags/findings, then re-run. Example:")
        print("    echo 'SEC100{...}' >> findings.txt")
        sys.exit(2)

    with open(FINDINGS, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()

    passed = 0
    for name, test, hint in CHECKS:
        ok = bool(test(text))
        passed += ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  -- still need to: {hint}"))

    print(f"\n{passed}/{len(CHECKS)} checks passed.")
    sys.exit(0 if passed == len(CHECKS) else 1)


if __name__ == "__main__":
    main()

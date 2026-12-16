#!/usr/bin/env python3
"""Grade the Module 23 detection lab. Standard library only.

Reads findings.txt (which you create from findings.template.txt) and checks each
answer against the known ground truth of the generated telemetry. Prints a
per-item PASS/FAIL and an overall result.

Usage:
    python3 -I check.py              # reads ./findings.txt
    python3 -I check.py FILE         # reads FILE

Exit code 0 = everything correct, 1 = something wrong / file missing.
"""
import os
import sys

# Ground truth for the shipped / generated telemetry.
EXPECT_IP = "203.0.113.66"
EXPECT_FAILED = 12
EXPECT_USER = "svc_backup"
EXPECT_MARKER = "SEC100{enc0ded_payl0ad_sp0tted}"

# For ATT&CK IDs we accept the base technique or any of its sub-techniques
# (e.g. "T1110" or "T1110.001" both pass for brute force).
EXPECT_BRUTEFORCE = "T1110"
EXPECT_VALIDACCT = "T1078"
EXPECT_OBFUSCATION = "T1027"
EXPECT_INGRESS = "T1105"


def parse(path):
    data = {}
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            data[key.strip().lower()] = val.strip()
    return data


def norm_id(value):
    return value.replace(" ", "").upper()


def id_matches(value, base):
    v = norm_id(value)
    return v == base or v.startswith(base + ".")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "findings.txt")

    if not os.path.exists(path):
        print("ERROR: {} not found.".format(path))
        print("Copy the template first:  cp findings.template.txt findings.txt")
        return 1

    data = parse(path)
    results = []  # (label, ok, detail)

    def check(label, ok, got, want):
        results.append((label, ok, "got '{}', expected {}".format(got, want)))

    # Finding 1
    got_ip = data.get("attacker_ip", "")
    check("attacker_ip", got_ip.strip() == EXPECT_IP, got_ip, EXPECT_IP)

    got_fail = data.get("failed_count", "")
    ok_fail = got_fail.strip().isdigit() and int(got_fail) == EXPECT_FAILED
    check("failed_count", ok_fail, got_fail, EXPECT_FAILED)

    got_user = data.get("compromised_user", "")
    check("compromised_user", got_user.strip().lower() == EXPECT_USER, got_user, EXPECT_USER)

    got_bf = data.get("attack_id_bruteforce", "")
    check("attack_id_bruteforce", id_matches(got_bf, EXPECT_BRUTEFORCE), got_bf, EXPECT_BRUTEFORCE + " (or a sub-technique)")

    got_va = data.get("attack_id_validaccounts", "")
    check("attack_id_validaccounts", id_matches(got_va, EXPECT_VALIDACCT), got_va, EXPECT_VALIDACCT + " (or a sub-technique)")

    # Finding 2
    got_marker = data.get("decoded_marker", "")
    check("decoded_marker", got_marker.strip().upper() == EXPECT_MARKER.upper(), got_marker, EXPECT_MARKER)

    got_ob = data.get("attack_id_obfuscation", "")
    check("attack_id_obfuscation", id_matches(got_ob, EXPECT_OBFUSCATION), got_ob, EXPECT_OBFUSCATION + " (or a sub-technique)")

    got_in = data.get("attack_id_ingress", "")
    check("attack_id_ingress", id_matches(got_in, EXPECT_INGRESS), got_in, EXPECT_INGRESS + " (or a sub-technique)")

    print("Module 23 detection lab - results")
    print("=" * 40)
    passed = 0
    for label, ok, detail in results:
        mark = "PASS" if ok else "FAIL"
        print("[{}] {:<26} {}".format(mark, label, "" if ok else detail))
        passed += 1 if ok else 0

    print("=" * 40)
    print("{}/{} checks passed".format(passed, len(results)))
    if passed == len(results):
        print("All correct. You generated telemetry, detected the activity, and mapped it to ATT&CK.")
        return 0
    print("Not done yet. Re-read the hints in lab/README.md and try again.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

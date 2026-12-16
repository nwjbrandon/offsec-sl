#!/usr/bin/env python3
"""
check.py -- self-checker for SEC-100 Module 13 (Cloud Computing Fundamentals).

It verifies the OFFLINE simulator path (cloudsim.py): it reads
./.cloudsim/state.json and ./findings.txt and confirms you reached each
exercise's success condition. It never tells you HOW to get there.

Run from this lab directory, after doing the exercises with cloudsim.py:

    python3 check.py

If you used LocalStack with the real AWS CLI instead, the per-exercise success
conditions in README.md are self-verifying (bucket listed, flag retrieved,
curl returns 403, policy read back). You can also replay the same steps through
cloudsim.py to get an automated PASS/FAIL here.
"""
import json
import os
import sys

BUCKET = "sec100-lab-bucket"
OBJECT = "report.csv"
FLAG = "SEC100{s3_object_exposed}"
STATE_FILE = os.path.join(os.getcwd(), ".cloudsim", "state.json")
FINDINGS_FILE = os.path.join(os.getcwd(), "findings.txt")

results = []


def record(name, ok, detail=""):
    results.append((name, ok, detail))
    tag = "PASS" if ok else "FAIL"
    line = f"[{tag}] {name}"
    if detail:
        line += f" -- {detail}"
    print(line)


def principal_is_anonymous(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for v in principal.values():
            if v == "*" or (isinstance(v, list) and "*" in v):
                return True
    return False


def _as_list(x):
    return x if isinstance(x, list) else [x]


def anonymous_can_read(bucket, arn):
    if bucket.get("block_public"):
        return False
    policy = bucket.get("policy")
    if not policy:
        return False
    for st in policy.get("Statement", []):
        if st.get("Effect") != "Allow":
            continue
        if not principal_is_anonymous(st.get("Principal")):
            continue
        acts = _as_list(st.get("Action"))
        if not any(a == "*" or a == "s3:GetObject" or a == "s3:*" for a in acts):
            continue
        res = _as_list(st.get("Resource"))
        if any(r == "*" or r == arn or (r.endswith("/*") and arn.startswith(r[:-1])) for r in res):
            return True
    return False


def policy_is_restrictive(policy):
    """True if NO statement uses a wildcard Principal, Action, or Resource."""
    if not policy:
        return False
    for st in policy.get("Statement", []):
        if principal_is_anonymous(st.get("Principal")):
            return False
        if any(a == "*" or a.endswith(":*") for a in _as_list(st.get("Action"))):
            return False
        if any(r == "*" or r.endswith("/*") for r in _as_list(st.get("Resource"))):
            return False
    return True


def main():
    if not os.path.exists(STATE_FILE):
        print("No simulator state found (./.cloudsim/state.json).")
        print("Work through the exercises with cloudsim.py first, then re-run check.py.")
        return 1

    with open(STATE_FILE, "r", encoding="utf-8") as f:
        state = json.load(f)
    bucket = state.get("buckets", {}).get(BUCKET)

    # Ex 2/3: bucket + object exist
    has_obj = bool(bucket and OBJECT in bucket.get("objects", {}))
    record("Exercise 2-3 (bucket and object created)", has_obj,
           f"s3://{BUCKET}/{OBJECT}" if has_obj else f"missing bucket {BUCKET} or object {OBJECT}")

    # Ex 3: the stored object carries the planted marker (proves correct upload)
    body = bucket["objects"][OBJECT]["body"] if has_obj else ""
    record("Exercise 3 (object content intact)", FLAG in body,
           "planted marker present" if FLAG in body else "marker not found in object")

    # Ex 5: the public misconfiguration is FIXED (anonymous read denied)
    arn = f"arn:aws:s3:::{BUCKET}/{OBJECT}"
    fixed = bucket is not None and not anonymous_can_read(bucket, arn)
    record("Exercise 5 (public access fixed)", fixed,
           "anonymous read is DENIED" if fixed else "object is STILL public -- fix it")

    # Ex 6: a restrictive bucket policy is attached (no wildcards)
    pol = bucket.get("policy") if bucket else None
    restrictive = policy_is_restrictive(pol)
    record("Exercise 6 (restrictive bucket policy)", restrictive,
           "policy present with no wildcards" if restrictive
           else "no restrictive policy attached (needs a named Principal/Action/Resource)")

    # Ex 7: findings.txt names the over-permissive statement
    finding_ok = False
    detail = "findings.txt not found"
    if os.path.exists(FINDINGS_FILE):
        with open(FINDINGS_FILE, "r", encoding="utf-8") as f:
            text = f.read()
        finding_ok = "FullAdmin" in text and "*" in text
        detail = "over-permissive statement named" if finding_ok else \
                 "findings.txt must name the offending Sid (FullAdmin) and its wildcard (*)"
    record("Exercise 7 (IAM over-permission identified)", finding_ok, detail)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print()
    if passed == total:
        print(f"Result: ALL {total} CHECKS PASSED -- lab complete.")
        return 0
    print(f"Result: {passed}/{total} checks passed -- keep going.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

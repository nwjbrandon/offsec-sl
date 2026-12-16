#!/usr/bin/env python3
"""
iam_audit.py -- reference solution for SEC-100 Module 13, Exercise 7.

A tiny, standard-library-only auditor that reads an IAM/identity policy JSON
document and flags OVER-PERMISSIVE statements -- the classic wildcard grants
that turn one leaked key into a full account takeover.

Usage:   python3 -I iam_audit.py <policy.json>

It flags any `Effect: Allow` statement that uses `Action: "*"` or `Resource: "*"`
(or a service-wide `svc:*` action), reports each, and prints a verdict.
"""
import json
import sys


def as_list(x):
    return x if isinstance(x, list) else [x]


def has_full_wildcard(values):
    return any(v == "*" for v in values)


def has_service_wildcard(values):
    return any(v.endswith(":*") for v in values)


def audit(policy):
    findings = []
    for st in policy.get("Statement", []):
        sid = st.get("Sid", "(no Sid)")
        effect = st.get("Effect")
        actions = as_list(st.get("Action", []))
        resources = as_list(st.get("Resource", []))
        if effect != "Allow":
            print(f"[ok]      Statement {sid!r}: Effect={effect} (not an Allow)")
            continue
        action_star = has_full_wildcard(actions)
        resource_star = has_full_wildcard(resources)
        if action_star and resource_star:
            print(f"[FINDING] Statement {sid!r}: Effect=Allow Action=* Resource=*  "
                  f"-> OVER-PERMISSIVE (wildcard admin: do anything to everything)")
            findings.append((sid, "wildcard admin (*:*)"))
        elif action_star:
            print(f"[FINDING] Statement {sid!r}: Effect=Allow Action=*  "
                  f"-> OVER-PERMISSIVE (every action on {resources})")
            findings.append((sid, "Action *"))
        elif resource_star:
            print(f"[FINDING] Statement {sid!r}: Effect=Allow Resource=*  "
                  f"-> OVER-PERMISSIVE ({actions} on every resource)")
            findings.append((sid, "Resource *"))
        elif has_service_wildcard(actions):
            print(f"[warn]    Statement {sid!r}: Effect=Allow with service-wide action {actions} "
                  f"-> broad; confirm it is intended")
        else:
            print(f"[ok]      Statement {sid!r}: scoped to {actions} on {resources}")
    return findings


def main(argv):
    if len(argv) != 1:
        print(__doc__)
        return 2
    with open(argv[0], "r", encoding="utf-8") as f:
        policy = json.load(f)
    findings = audit(policy)
    print()
    if findings:
        worst = ", ".join(f"{sid} ({why})" for sid, why in findings)
        print(f"VERDICT: policy grants excessive access via statement(s): {worst}.")
        return 1
    print("VERDICT: no wildcard over-permissions found.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

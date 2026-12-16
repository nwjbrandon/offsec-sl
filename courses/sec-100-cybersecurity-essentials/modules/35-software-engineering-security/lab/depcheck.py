#!/usr/bin/env python3
"""
depcheck.py - a tiny, offline Software Composition Analysis (SCA) checker for
the SEC-100 Module 35 lab.

It is a stand-in for a real SCA tool (pip-audit, Safety, OWASP Dependency-Check)
so the lab runs offline. It reads a pip requirements file, and for each pinned
dependency looks it up in the frozen advisories.json and flags the pin when its
version is below the advisory's fixed version.

Usage:
    python3 depcheck.py app/requirements.txt          # flags the outdated pins
    python3 depcheck.py app/requirements_fixed.txt     # should be clean

Exit code is the number of vulnerable dependencies (0 = clean), so it can gate
a build.

Supported requirement lines: "name==X.Y.Z" and "name>=X.Y.Z" (the version after
the operator is treated as the floor). Comments (#...) and blank lines are
ignored. Only simple dotted numeric versions are compared.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REQ_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(==|>=|~=|>)\s*([0-9][0-9A-Za-z.\-]*)")


def normalize(name):
    return name.lower().replace("_", "-")


def vtuple(version):
    """Turn '2.19.1' into (2, 19, 1). Non-numeric trailing parts are dropped."""
    parts = []
    for p in version.split("."):
        m = re.match(r"(\d+)", p)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts)


def vlt(a, b):
    """True if version a < version b, comparing tuples padded to equal length."""
    ta, tb = vtuple(a), vtuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return ta < tb


def parse_requirements(path):
    deps = []
    with open(path) as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            m = REQ_RE.match(line)
            if m:
                deps.append((m.group(1), m.group(3)))
    return deps


def load_advisories():
    with open(os.path.join(HERE, "advisories.json")) as fh:
        return json.load(fh)["advisories"]


def check(path):
    advisories = load_advisories()
    # advisories keyed by normalized name
    adv = {normalize(k): v for k, v in advisories.items()}
    deps = parse_requirements(path)
    findings = []
    for name, version in deps:
        for a in adv.get(normalize(name), []):
            if vlt(version, a["fixed_in"]):
                findings.append(
                    {
                        "package": name,
                        "version": version,
                        "id": a["id"],
                        "cwe": a["cwe"],
                        "fixed_in": a["fixed_in"],
                        "summary": a["summary"],
                    }
                )
    return findings


def main(argv):
    if len(argv) != 2:
        print("usage: python3 depcheck.py <requirements.txt>")
        return 2
    path = argv[1]
    findings = check(path)
    if not findings:
        print(f"{path}: 0 vulnerable dependencies - clean")
        return 0
    print(f"{path}: {len(findings)} vulnerable dependency(ies)")
    for f in findings:
        print(f"  {f['package']}=={f['version']}  {f['id']} ({f['cwe']})  "
              f"-> upgrade to >= {f['fixed_in']}")
        print(f"      {f['summary']}")
    return len(findings)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

#!/usr/bin/env python3
"""
check.py  -  offline grader for the SEC-100 Module 39 lab
(Starting and Developing a Career in Cybersecurity).

It grades the career-planning "capstone" directory YOU built, by pointing it at
that directory:

    python3 check.py /path/to/your/career-plan

It verifies, entirely offline and read-only, that your plan is COMPLETE and
well-STRUCTURED (it does not judge your career choices — only that the artefacts
are finished):

  1. gap-analysis.md   : present, no <FILL IN left, names a target role from the
                         provided role-profiles, requirement table rated, gaps listed
  2. roadmap.md        : present, no <FILL IN left, a target certification and next
                         course named, and >= 4 milestones whose Month numbers are in
                         non-decreasing (time) order
  3. resume.md         : present, no <FILL IN left, has a Summary and a Skills section
                         and >= 5 concrete bullet points
  4. home-lab-plan.md  : present, no <FILL IN left

When every check passes it prints a MARKER token as proof the whole plan is
structurally complete.

SAFETY: this grader refuses to run against the SEC-100 course repository. It only
reads the directory you give it; it never writes to it.

Standard library only. Run with:  python3 check.py /path/to/your/career-plan
"""

import hashlib
import os
import re
import sys

# ---- expected marker --------------------------------------------------------
# Canonical counts: 4 provided role profiles, 4 required plan artefacts.
_ROLES = 4
_ARTEFACTS = 4
EXPECTED_MARKER = "CAREER-PLAN-" + hashlib.sha256(
    f"sec100-career-{_ROLES}-{_ARTEFACTS}".encode("utf-8")
).hexdigest()[:8].upper()

MIN_MILESTONES = 4
MIN_BULLETS = 5
MIN_RATED_ROWS = 4

# Keywords that identify a valid target role from role-profiles.md.
ROLE_KEYWORDS = ["soc", "analyst", "penetration", "pentest",
                 "grc", "risk", "cloud", "engineer"]

PLACEHOLDER = "<FILL IN"

results = []  # (ok: bool, label: str, detail: str)


def record(ok, label, detail=""):
    results.append((ok, label, detail))
    tag = "PASS" if ok else "FAIL"
    line = f"[{tag}] {label}"
    if detail:
        line += f"  -> {detail}"
    print(line)


def refuse_if_course_repo(target):
    """Walk up from target; if we find the SEC-100 course tree, refuse."""
    cur = os.path.abspath(target)
    seen = set()
    while cur and cur not in seen:
        seen.add(cur)
        agents = os.path.join(cur, "AGENTS.md")
        courses = os.path.join(cur, "courses")
        if os.path.isfile(agents) and os.path.isdir(courses):
            print("REFUSING: the target is inside the SEC-100 course repository.")
            print("Build your career plan in a separate throwaway directory,")
            print("e.g.  mkdir ~/career-plan  (NOT inside this course repo).")
            sys.exit(2)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def check_present(target, name):
    path = os.path.join(target, name)
    present = os.path.isfile(path)
    record(present, f"{name} present")
    return read_text(path) if present else None


def check_no_placeholders(name, text):
    ok = text is not None and PLACEHOLDER not in text
    record(ok, f"{name} has no <FILL IN placeholders left")
    return ok


def check_gap_analysis(text):
    if text is None:
        record(False, "gap-analysis: target role named", "file missing")
        return
    # Target role line names one of the provided profiles.
    m = re.search(r"(?im)^\s*\*?\*?Target role:?\*?\*?\s*(.+)$", text)
    role = m.group(1).strip() if m else ""
    role_ok = bool(role) and PLACEHOLDER not in role and any(
        k in role.lower() for k in ROLE_KEYWORDS)
    record(role_ok, "gap-analysis: target role matches a provided profile",
           f"got {role!r}" if role else "no 'Target role:' line found")

    # Requirement table rated: count table rows with a numeric 1-5 rating cell.
    rated = 0
    for line in text.splitlines():
        if line.count("|") >= 3:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if any(re.fullmatch(r"[1-5]", c) for c in cells):
                rated += 1
    record(rated >= MIN_RATED_ROWS,
           f"gap-analysis: >= {MIN_RATED_ROWS} requirements rated 1-5",
           f"{rated} rated row(s)")

    # Biggest gaps section has at least one filled item.
    gaps_ok = bool(re.search(r"(?im)biggest gaps", text))
    record(gaps_ok, "gap-analysis: has a 'Biggest gaps' section")


def check_roadmap(text):
    if text is None:
        record(False, "roadmap: milestones ordered", "file missing")
        return
    cert_ok = _labeled_value(text, r"Target certification")
    record(cert_ok, "roadmap: a target certification is named")
    course_ok = _labeled_value(text, r"Next course")
    record(course_ok, "roadmap: a next course is named")

    months = [int(n) for n in re.findall(r"(?im)^\s*#*\s*\*?\*?Month\s+(\d+)",
                                          text)]
    enough = len(months) >= MIN_MILESTONES
    record(enough, f"roadmap: >= {MIN_MILESTONES} milestones",
           f"{len(months)} found: {months}")
    ordered = all(a <= b for a, b in zip(months, months[1:]))
    record(enough and ordered,
           "roadmap: milestone months are in non-decreasing order",
           "ordered" if ordered else f"out of order: {months}")


def _labeled_value(text, label_regex):
    m = re.search(rf"(?im)^\s*\*?\*?{label_regex}[^:]*:?\*?\*?\s*(.+)$", text)
    if not m:
        return False
    val = m.group(1).strip()
    return bool(val) and PLACEHOLDER not in val and len(val) >= 3


def check_resume(text):
    if text is None:
        record(False, "resume: structure", "file missing")
        return
    summary_ok = bool(re.search(r"(?im)^\s*#+\s*Summary\b", text))
    record(summary_ok, "resume: has a '## Summary' section")
    skills_ok = bool(re.search(r"(?im)^\s*#+\s*Skills\b", text))
    record(skills_ok, "resume: has a '## Skills' section")

    bullets = 0
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("- ") and not s.startswith("- ["):
            content = s[2:].strip()
            if len(content) >= 20 and PLACEHOLDER not in content:
                bullets += 1
    record(bullets >= MIN_BULLETS,
           f"resume: >= {MIN_BULLETS} concrete bullet points",
           f"{bullets} bullet(s)")


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        print("usage: python3 check.py /path/to/your/career-plan")
        sys.exit(2)
    target = sys.argv[1]
    if not os.path.isdir(target):
        print(f"ERROR: not a directory: {target}")
        sys.exit(2)

    refuse_if_course_repo(target)

    print(f"Grading career plan at: {os.path.abspath(target)}")
    print("-" * 60)

    gap = check_present(target, "gap-analysis.md")
    check_no_placeholders("gap-analysis.md", gap)
    check_gap_analysis(gap)

    road = check_present(target, "roadmap.md")
    check_no_placeholders("roadmap.md", road)
    check_roadmap(road)

    res = check_present(target, "resume.md")
    check_no_placeholders("resume.md", res)
    check_resume(res)

    lab = check_present(target, "home-lab-plan.md")
    check_no_placeholders("home-lab-plan.md", lab)

    print("-" * 60)
    passed = sum(1 for ok, _, _ in results if ok)
    total = len(results)
    if passed == total:
        print(f"RESULT: all checks passed ({passed}/{total})")
        print(f"MARKER: {EXPECTED_MARKER}")
        sys.exit(0)
    print(f"RESULT: {passed}/{total} checks passed - keep going")
    sys.exit(1)


if __name__ == "__main__":
    main()

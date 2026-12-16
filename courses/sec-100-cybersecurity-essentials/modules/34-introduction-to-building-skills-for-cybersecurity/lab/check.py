#!/usr/bin/env python3
"""
check.py  -  offline grader for the SEC-100 Module 34 lab
(Introduction to Building Skills for Cybersecurity).

It grades the throwaway "security lab notebook" repository YOU built, by
pointing it at that directory:

    python3 check.py /path/to/your/sec-lab-notebook

It verifies, entirely offline and read-only:

  1. the target is a git repository (has .git) ...
  2. ... with at least 4 commits and non-empty commit messages
  3. the expected project structure exists:
        README.md, notes/ (>=1 .md entry), scripts/skill_inventory.py,
        learning-plan.md
  4. the notebook entry was filled in (no <FILL IN placeholders left)
  5. the learning plan was completed (no <FILL IN left, >=3 next steps marked)
  6. scripts/skill_inventory.py runs and prints the correct MARKER

SAFETY: this grader refuses to run against the SEC-100 course repository.
It only reads the directory you give it; it never writes to it and never
runs git commands against the course repo.
"""

import hashlib
import os
import re
import subprocess
import sys

# ---- expected marker (computed the same way skill_inventory.py does) --------
# Canonical counts from the starter's SKILL_AREAS: 5 areas, 19 sampled modules.
_AREAS = 5
_MODULES = 19
EXPECTED_MARKER = "BUILD-SKILLS-" + hashlib.sha256(
    f"sec100-build-skills-{_AREAS}-{_MODULES}".encode("utf-8")
).hexdigest()[:8].upper()

MIN_COMMITS = 4
MIN_NEXT_STEPS = 3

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
            print("Build your lab notebook in a separate throwaway directory,")
            print("e.g.  mkdir ~/sec-lab-notebook  (NOT inside this course repo).")
            sys.exit(2)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def git(target, *args):
    try:
        out = subprocess.run(
            ["git", "-C", target, *args],
            capture_output=True, text=True, check=False,
        )
        return out.returncode, out.stdout.strip(), out.stderr.strip()
    except FileNotFoundError:
        return 127, "", "git not found"


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def check_git(target):
    if not os.path.isdir(os.path.join(target, ".git")):
        record(False, "git repository present", "no .git directory found")
        return
    record(True, "git repository present")

    rc, out, _ = git(target, "rev-list", "--count", "HEAD")
    count = int(out) if rc == 0 and out.isdigit() else 0
    record(count >= MIN_COMMITS,
           f"at least {MIN_COMMITS} commits",
           f"found {count}")

    rc, out, _ = git(target, "log", "--pretty=%s")
    msgs = [m for m in out.splitlines() if m.strip()]
    record(bool(msgs) and all(len(m.strip()) >= 3 for m in msgs),
           "commit messages are non-empty",
           f"{len(msgs)} message(s)")


def check_structure(target):
    readme = os.path.join(target, "README.md")
    record(os.path.isfile(readme), "README.md present")

    notes_dir = os.path.join(target, "notes")
    entries = []
    if os.path.isdir(notes_dir):
        entries = [f for f in os.listdir(notes_dir) if f.endswith(".md")]
    record(bool(entries), "notes/ has at least one .md entry",
           f"{len(entries)} entr(y/ies)")

    script = os.path.join(target, "scripts", "skill_inventory.py")
    record(os.path.isfile(script), "scripts/skill_inventory.py present")

    plan = os.path.join(target, "learning-plan.md")
    record(os.path.isfile(plan), "learning-plan.md present")

    return entries


def check_notebook_entry(target, entries):
    if not entries:
        record(False, "notebook entry filled in", "no entry to check")
        return
    ok_any = False
    for name in entries:
        text = read_text(os.path.join(target, "notes", name)) or ""
        if "<FILL IN" not in text and len(text.strip()) > 40:
            ok_any = True
            break
    record(ok_any, "notebook entry filled in (no <FILL IN placeholders)")


def check_plan(target):
    text = read_text(os.path.join(target, "learning-plan.md"))
    if text is None:
        record(False, "learning plan completed", "learning-plan.md unreadable")
        return
    no_placeholders = "<FILL IN" not in text
    marked = len(re.findall(r"-\s*\[[xX]\]", text))
    record(no_placeholders, "learning plan has no <FILL IN placeholders left")
    record(marked >= MIN_NEXT_STEPS,
           f"learning plan marks >= {MIN_NEXT_STEPS} next steps",
           f"{marked} marked")


def check_script(target):
    script = os.path.join(target, "scripts", "skill_inventory.py")
    if not os.path.isfile(script):
        record(False, "skill_inventory.py runs and prints MARKER", "script missing")
        return
    out = subprocess.run(
        [sys.executable, "-I", script],
        capture_output=True, text=True, check=False,
        cwd=os.path.join(target, "scripts"),
    )
    if out.returncode != 0:
        detail = (out.stderr.strip().splitlines() or ["non-zero exit"])[-1]
        record(False, "skill_inventory.py runs without error", detail)
        return
    record(True, "skill_inventory.py runs without error")
    m = re.search(r"MARKER:\s*(\S+)", out.stdout)
    found = m.group(1) if m else None
    record(found == EXPECTED_MARKER,
           "skill_inventory.py prints the correct MARKER",
           f"got {found!r}")


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        print("usage: python3 check.py /path/to/your/sec-lab-notebook")
        sys.exit(2)
    target = sys.argv[1]
    if not os.path.isdir(target):
        print(f"ERROR: not a directory: {target}")
        sys.exit(2)

    refuse_if_course_repo(target)

    print(f"Grading lab notebook at: {os.path.abspath(target)}")
    print("-" * 60)
    check_git(target)
    entries = check_structure(target)
    check_notebook_entry(target, entries)
    check_plan(target)
    check_script(target)
    print("-" * 60)

    passed = sum(1 for ok, _, _ in results if ok)
    total = len(results)
    if passed == total:
        print(f"RESULT: all checks passed ({passed}/{total})")
        sys.exit(0)
    print(f"RESULT: {passed}/{total} checks passed - keep going")
    sys.exit(1)


if __name__ == "__main__":
    main()

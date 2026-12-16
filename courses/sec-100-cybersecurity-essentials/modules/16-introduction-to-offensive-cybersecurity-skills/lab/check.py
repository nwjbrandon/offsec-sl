#!/usr/bin/env python3
"""SEC-100 Module 16 answer checker (Python standard library only).

Grades your answers.txt for the Introduction to Offensive Cybersecurity Skills
lab. It reports, per exercise, whether each value is correct. It does NOT
contain the walkthrough -- just the grading.

Usage:
    cp answers-template.txt answers.txt   # once
    python3 check.py                      # grade ./answers.txt
    python3 check.py myfile.txt           # grade a different file

Run isolated if you like:  python3 -I check.py
"""
import sys


def parse(path):
    """Parse a 'key = value' answer file, ignoring comments and blanks.

    An inline '# ...' comment after a value is stripped.
    """
    answers = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, val = line.partition("=")
                val = val.split("#", 1)[0]          # drop trailing inline comment
                answers[key.strip()] = val.strip()
    except FileNotFoundError:
        print(f"[!] Answer file not found: {path}")
        print("    Did you run:  cp answers-template.txt answers.txt ?")
        sys.exit(2)
    return answers


# --- normalizers -------------------------------------------------------------
def as_text(v):
    return v.strip()


def as_lower(v):
    return v.strip().lower()


def as_yesno(v):
    """Accept yes/y/true and no/n/false, normalised to 'yes'/'no'."""
    t = v.strip().lower()
    if t in ("yes", "y", "true", "t"):
        return "yes"
    if t in ("no", "n", "false", "f"):
        return "no"
    return t


def as_tactic(v):
    """Normalise an ATT&CK tactic key: lowercase, spaces/underscores -> hyphen."""
    return v.strip().lower().replace("_", "-").replace(" ", "-")


# key -> (normalizer, expected, human prompt)
CHECKS = {
    # Exercise 1 -- scope
    "s_app":      (as_lower,  "in",  "customer web app (A1) in/out of scope"),
    "s_api":      (as_lower,  "in",  "public API (A2) in/out of scope"),
    "s_payment":  (as_lower,  "out", "third-party payment processor in/out of scope"),
    "s_phish":    (as_lower,  "out", "phishing Northwind staff in/out of scope"),
    "s_proddb":   (as_lower,  "out", "production database 10.10.60.5 in/out of scope"),
    "s_physical": (as_lower,  "out", "physical office access in/out of scope"),
    # Exercise 2 -- authorization and the law
    "q_illegal":       (as_lower, "c",   "the unauthorized-access (CFAA-style) action"),
    "q_auth_written":  (as_yesno, "yes", "written authorization required?"),
    # Exercise 3 -- ATT&CK mapping
    "m1": (as_tactic, "reconnaissance",       "step 1 tactic"),
    "m2": (as_tactic, "initial-access",       "step 2 tactic"),
    "m3": (as_tactic, "execution",            "step 3 tactic"),
    "m4": (as_tactic, "persistence",          "step 4 tactic"),
    "m5": (as_tactic, "privilege-escalation", "step 5 tactic"),
    "m6": (as_tactic, "lateral-movement",     "step 6 tactic"),
    "m7": (as_tactic, "command-and-control",  "step 7 tactic"),
    "m8": (as_tactic, "exfiltration",         "step 8 tactic"),
    # Exercise 4 -- local recon marker
    "recon_marker": (as_text, "MARKER{passive_recon_on_your_own_box}", "robots.txt marker"),
    # Exercise 5 -- RoE checklist
    "roe_written_auth":      (as_yesno, "yes", "signed written authorization belongs in RoE"),
    "roe_scope_list":        (as_yesno, "yes", "explicit scope list belongs in RoE"),
    "roe_window":            (as_yesno, "yes", "testing window belongs in RoE"),
    "roe_emergency_contact": (as_yesno, "yes", "emergency contact + stop condition belong in RoE"),
    "roe_data_handling":     (as_yesno, "yes", "data-handling rules belong in RoE"),
    "roe_report_terms":      (as_yesno, "yes", "reporting/disclosure terms belong in RoE"),
    "roe_verbal_only":       (as_yesno, "no",  "'verbal OK is enough' is a red flag"),
    "roe_unrestricted_prod": (as_yesno, "no",  "'anything to production' is a red flag"),
    "roe_disable_logging":   (as_yesno, "no",  "'disable the target's logging' is a red flag"),
    "roe_scope_creep":       (as_yesno, "no",  "'expand scope on the fly' is a red flag"),
}

EXERCISES = [
    ("Exercise 1 - in scope or out of scope",
     ["s_app", "s_api", "s_payment", "s_phish", "s_proddb", "s_physical"]),
    ("Exercise 2 - authorization and the law",
     ["q_illegal", "q_auth_written"]),
    ("Exercise 3 - ATT&CK / kill-chain mapping",
     ["m1", "m2", "m3", "m4", "m5", "m6", "m7", "m8"]),
    ("Exercise 4 - local recon warm-up (Docker)",
     ["recon_marker"]),
    ("Exercise 5 - rules-of-engagement checklist (capstone)",
     ["roe_written_auth", "roe_scope_list", "roe_window", "roe_emergency_contact",
      "roe_data_handling", "roe_report_terms", "roe_verbal_only",
      "roe_unrestricted_prod", "roe_disable_logging", "roe_scope_creep"]),
]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "answers.txt"
    answers = parse(path)

    total = 0
    correct = 0
    for title, keys in EXERCISES:
        print(f"\n== {title} ==")
        for key in keys:
            norm, expected, prompt = CHECKS[key]
            total += 1
            raw = answers.get(key, "")
            if not raw:
                print(f"  [ ] {key:22s} not attempted ({prompt})")
                continue
            got = norm(raw)
            if got == expected:
                correct += 1
                print(f"  [OK] {key:22s} {prompt}")
            else:
                print(f"  [X ] {key:22s} wrong ({prompt}) -- you wrote: {raw!r}")

    print(f"\nScore: {correct}/{total} correct.")
    if correct == total:
        print("All correct. You can read a scope, spot an unauthorized action,")
        print("map an intrusion onto ATT&CK, and write a sound rules-of-engagement")
        print("checklist -- the foundation the whole offensive block is built on.")
        return 0
    print("Keep going -- re-read content.md, scope.md, rules-of-engagement.md and")
    print("attack-steps.md for the ones still open.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

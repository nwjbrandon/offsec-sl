#!/usr/bin/env python3
# PEN-200 Module 02 - Report Writing for Penetration Testers : rubric grader.
#
# Checks a learner-written finding (and optionally a mini-report section) against
# the rubric taught in content.md. It does NOT grade your prose for quality; it
# checks that the required structure is present, that a CVSS v3.1 vector is
# present and valid, that the severity label matches the score RECOMPUTED from
# that vector (official FIRST v3.1 formula), and that reproduction/remediation/
# evidence are present.
#
# Pure standard library. Run it isolated so nothing in the working directory is
# imported by accident:
#
#     python3 -I grader.py finding.md [report.md]
#
# Exit code 0 => every required check passed. Non-zero => something is missing.

import math
import re
import sys

# ------------------------------------------------------------------ CVSS v3.1

# Metric value tables from the FIRST CVSS v3.1 specification.
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.00}       # Confidentiality / Integrity / Availability (High/Low/None)
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}       # Privileges Required, Scope Unchanged
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}       # Privileges Required, Scope Changed

BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

VECTOR_RE = re.compile(r"CVSS:3\.1/(?:[A-Za-z]+:[A-Za-z]+/?)+")


def cvss_roundup(value):
    """Official CVSS v3.1 roundup: ceil to one decimal, integer-safe."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(text):
    """Return {metric: value} for the first CVSS:3.1 vector in text, or None."""
    m = VECTOR_RE.search(text)
    if not m:
        return None
    metrics = {}
    for part in m.group(0).split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k.upper()] = v.upper()
    return metrics


def cvss_base_score(metrics):
    """Compute the CVSS v3.1 base score. Returns (score, error_or_None)."""
    for k in BASE_METRICS:
        if k not in metrics:
            return None, "missing metric %s" % k
    try:
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None, "Scope (S) must be U or C"
        av, ac, ui = AV[metrics["AV"]], AC[metrics["AC"]], UI[metrics["UI"]]
        pr = (PR_U if scope == "U" else PR_C)[metrics["PR"]]
        c, i, a = CIA[metrics["C"]], CIA[metrics["I"]], CIA[metrics["A"]]
    except KeyError as e:
        return None, "invalid metric value: %s" % e

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0, None
    if scope == "U":
        return cvss_roundup(min(impact + exploitability, 10)), None
    return cvss_roundup(min(1.08 * (impact + exploitability), 10)), None


def severity_band(score):
    if score == 0.0:
        return "none"
    if score <= 3.9:
        return "low"
    if score <= 6.9:
        return "medium"
    if score <= 8.9:
        return "high"
    return "critical"


# ------------------------------------------------------------------ helpers

def read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as e:
        print("[!] cannot read %s: %s" % (path, e))
        sys.exit(2)


def has_heading(text, *keywords):
    """True if a markdown heading / bold label line contains any keyword."""
    for line in text.splitlines():
        s = line.strip().lower()
        if s.startswith("#") or (s.startswith("**") or "**" in s) or s.startswith("-"):
            if any(k in s for k in keywords):
                return True
    # fall back: keyword present as a label anywhere followed by a colon
    low = text.lower()
    return any((k + ":") in low or ("**" + k) in low for k in keywords)


def count_numbered_steps(text):
    return len(re.findall(r"(?m)^\s*\d+[.)]\s+\S", text))


class Rubric:
    def __init__(self):
        self.items = []

    def check(self, name, ok, detail=""):
        self.items.append((name, bool(ok), detail))
        mark = "PASS" if ok else "FAIL"
        line = "  [%s] %s" % (mark, name)
        if detail:
            line += " -- " + detail
        print(line)

    def passed(self):
        return all(ok for _, ok, _ in self.items)

    def summary(self):
        p = sum(1 for _, ok, _ in self.items if ok)
        return p, len(self.items)


# ------------------------------------------------------------------ checks

def grade_finding(text, r):
    print("\n== Finding checks ==")

    r.check("Has a title heading", has_heading(text, "title", "finding") or
            bool(re.match(r"\s*#\s+\S", text)),
            "start with '# <weakness> in <location>'")

    r.check("Has an Affected asset / location", has_heading(text, "asset", "location", "affected", "url", "endpoint"))
    r.check("Has a Description", has_heading(text, "description"))
    r.check("Has an Impact section", has_heading(text, "impact"))

    steps_ok = has_heading(text, "reproduc", "steps") and count_numbered_steps(text) >= 2
    r.check("Has >=2 numbered reproduction steps", steps_ok,
            "found %d numbered step(s)" % count_numbered_steps(text))

    r.check("Reproduction gives an observable result",
            bool(re.search(r"\b(uid=|gid=|200 OK|HTTP/1|response|output|returns|observe)\b", text, re.I)),
            "state what confirms success (e.g. 'response contains uid=0(root)')")

    r.check("Has Evidence referencing an artifact",
            has_heading(text, "evidence") and bool(re.search(r"\.(txt|png|log|json|pcap)\b|evidence/", text, re.I)),
            "reference a saved request/response/screenshot file")

    rem_ok = has_heading(text, "remediation", "fix", "mitigation")
    r.check("Has a Remediation section", rem_ok)
    # actionable remediation heuristic: mentions a concrete control
    r.check("Remediation names a concrete control",
            bool(re.search(r"subprocess|shell=false|shell\s*=\s*false|allowlist|allow-list|parameter|argument list|validate|disable|firewall|least privilege|escape|saniti", text, re.I)),
            "name the specific fix, not 'patch it'")

    r.check("References CWE / advisory / OWASP / ATT&CK",
            bool(re.search(r"CWE-\d+|OWASP|T1190|CVE-\d{4}-\d+", text, re.I)))

    # ---- CVSS
    print("\n== CVSS checks ==")
    metrics = parse_vector(text)
    if not metrics:
        r.check("Contains a CVSS:3.1 vector string", False,
                "expected e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        return
    r.check("Contains a CVSS:3.1 vector string", True, "/".join("%s:%s" % (k, metrics.get(k, "?")) for k in BASE_METRICS))

    score, err = cvss_base_score(metrics)
    r.check("CVSS vector is valid and scorable", err is None, err or ("base score = %.1f" % score))
    if err is not None:
        return

    band = severity_band(score)
    print("      -> computed base score %.1f (%s)" % (score, band.title()))

    # Does the stated severity label match the computed band?
    low = text.lower()
    stated = None
    for b in ("critical", "high", "medium", "low", "none", "informational", "info"):
        if re.search(r"severity\W+.*\b%s\b" % b, low) or re.search(r"\b%s\b" % b, low):
            stated = "info" if b in ("informational", "info") else b
            break
    r.check("Stated severity matches computed band",
            stated == band or (stated == "info" and band == "none"),
            "report says '%s', vector computes '%s'" % (stated, band))


def grade_report(text, r):
    print("\n== Mini-report checks ==")
    r.check("Has an Executive summary", has_heading(text, "executive summary", "executive"))
    r.check("Has a Scope / methodology section", has_heading(text, "scope", "methodology"))
    r.check("States testing limitations", has_heading(text, "limitation", "not tested", "out of scope", "out-of-scope"))
    r.check("Has a findings summary table",
            ("|" in text and bool(re.search(r"sever", text, re.I))),
            "a markdown table of findings with a Severity column")
    r.check("Has a remediation / recommendations summary",
            has_heading(text, "remediation", "recommendation"))


def main(argv):
    if len(argv) < 2:
        print(__doc__ or "usage: python3 -I grader.py finding.md [report.md]")
        return 2

    r = Rubric()
    grade_finding(read(argv[1]), r)

    if len(argv) >= 3:
        grade_report(read(argv[2]), r)

    p, total = r.summary()
    print("\n== Result: %d/%d checks passed ==" % (p, total))
    if r.passed():
        print("All required checks passed. Compare your write-up against answers/ for quality.")
        return 0
    print("Some checks failed. See [FAIL] lines above and fix them, then re-run.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

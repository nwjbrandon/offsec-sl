#!/usr/bin/env python3
"""
IR-200 Module 12 — Post-Mortem Reporting
Deterministic grader for the post-incident report + remediation plan of case
IR-2026-0455 (WEB01, Calder Shipping Co.).

This is the FINAL module of the course. The incident it closes out is the same
one detected (M06), evidenced (M07-08), contained (M09), eradicated and recovered
(M10) and impact-assessed (M11) in the earlier modules. Here the learner writes
the post-mortem: executive summary, timeline, 5-whys root-cause analysis, impact
and metrics, what worked / what didn't (blamelessly), a prioritised remediation
plan with owners, lessons learned, and a distribution list.

The grader is the stand-in for the review the report gets before it is signed off
and circulated: it validates a submitted postmortem.json and returns one flag per
passed check. It serves the closed incident's artifacts under /intake.

No external dependencies beyond Flask. Runs fully offline.
"""
import os
import re
from datetime import datetime

from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/intake")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Ground truth drawn from the closed incident's artifacts (intake/)
# ---------------------------------------------------------------------------
INCIDENT_ID = "ir-2026-0455"

# Milestone timestamps the timeline MUST contain (matched as substrings, case/colon
# normalised). These are the load-bearing moments of the lifecycle.
REQUIRED_TIMELINE_MARKS = [
    "2026-12-11t03:14",   # initial access (POST /upload.php -> web shell)
    "2026-12-14t08:40",   # detection (SOC beacon correlation)
    "2026-12-14t09:05",   # containment (quarantine VLAN)
]

# Root-cause vocabulary.
RC_CAUSE_TERMS = ["cve-2026-48155", "2.3.4", "unpatched", "patch", "2.3.1", "input validation"]
RC_SYMPTOM_TERMS = ["web shell", "webshell", "thumb.php", "beacon", "c2"]

# Metric expectations (computed from the artifacts).
#   dwell: 2026-12-11T03:14 -> 2026-12-14T08:40  ~= 77.4 h
#   contain: 2026-12-14T08:40 -> 2026-12-14T09:05 = 25 min
DWELL_RANGE = (70.0, 82.0)
CONTAIN_RANGE = (20.0, 30.0)

VALID_PRIORITIES = {"p1", "p2", "p3", "critical", "high", "medium", "low"}
VALID_CATEGORIES = {"root_cause", "detection", "prevention", "process", "recovery", "hardening"}

# Blameless-culture guard: a post-mortem names systems and processes, never culprits.
BLAME_PATTERNS = [
    r"\bblame", r"\bat fault\b", r"\bfault of\b", r"\bincompeten", r"\bstupid",
    r"\bnegligen", r"\bidiot", r"\bshould be fired\b", r"\bgot fired\b",
    r"\bto blame\b", r"\bcareless\b",
]

FLAGS = {
    "report": "FLAG{report_structure_complete}",
    "timeline": "FLAG{timeline_reconstructed}",
    "root_cause": "FLAG{root_cause_chain_correct}",
    "impact": "FLAG{impact_quantified}",
    "remediation": "FLAG{remediation_actionable}",
    "capstone": "FLAG{postmortem_complete}",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def norm(v):
    return str(v).strip().lower() if v is not None else ""


def nonempty_strings(seq):
    """Return the non-empty strings in a list (of strings or dicts-joined)."""
    out = []
    if not isinstance(seq, list):
        return out
    for item in seq:
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
        elif isinstance(item, dict):
            joined = " ".join(str(x) for x in item.values() if str(x).strip())
            if joined.strip():
                out.append(joined.strip())
    return out


def gather_text(value):
    """Flatten any string/list/dict into one lowercase text blob."""
    parts = []

    def walk(v):
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(value)
    return " ".join(parts).lower()


def parse_ts(s):
    """Parse an ISO-8601-ish timestamp to a datetime, or None."""
    t = str(s).strip().replace("Z", "+00:00").replace("z", "+00:00")
    for fmt in (None,):
        try:
            return datetime.fromisoformat(t)
        except ValueError:
            pass
    # date-only fallback
    try:
        return datetime.fromisoformat(t[:10])
    except ValueError:
        return None


def to_float(v):
    try:
        return float(str(v).strip().split()[0])
    except (ValueError, IndexError, AttributeError):
        return None


# ---------------------------------------------------------------------------
# Checks — each returns (passed, detail)
# ---------------------------------------------------------------------------
REQUIRED_SECTIONS = [
    "executive_summary", "timeline", "root_cause_analysis", "impact",
    "metrics", "what_worked", "what_didnt", "remediation_plan",
    "lessons_learned", "distribution",
]


def check_report(sub):
    md = sub.get("metadata") or {}
    if norm(md.get("incident_id")).replace(" ", "") != INCIDENT_ID:
        return False, "metadata.incident_id must be the case id IR-2026-0455 (see 00_case_closure_brief.md)"
    missing = [s for s in REQUIRED_SECTIONS if not sub.get(s)]
    if missing:
        return False, f"report is missing required section(s): {', '.join(missing)}"
    es = str(sub.get("executive_summary") or "").strip()
    if len(es) < 200:
        return False, "executive_summary is too thin — a leadership reader needs the whole incident in one paragraph (>=200 chars)"
    esl = es.lower()
    if "web01" not in esl:
        return False, "executive_summary should name the affected host (WEB01)"
    if not any(t in esl for t in ("parceltrack", "cve-2026-48155", "upload")):
        return False, "executive_summary should state what was exploited (ParcelTrack / the upload flaw / CVE-2026-48155)"
    return True, "all report sections present; executive summary is substantive and grounded in the incident"


def check_timeline(sub):
    tl = sub.get("timeline") or []
    if not isinstance(tl, list) or len(tl) < 6:
        return False, "timeline must be a list of at least 6 events (reconstruct from 01_incident_timeline.csv)"
    for e in tl:
        if not isinstance(e, dict) or not str(e.get("time") or "").strip() or not str(e.get("event") or "").strip():
            return False, "every timeline entry needs a non-empty 'time' and 'event'"
    blob = gather_text(tl).replace(" ", "")
    missing = [m for m in REQUIRED_TIMELINE_MARKS if m.replace(" ", "") not in blob]
    if missing:
        return False, f"timeline is missing milestone timestamp(s): {', '.join(missing)} (initial access / detection / containment)"
    # chronological order over the entries we can parse
    times = [parse_ts(e.get("time")) for e in tl]
    seq = [t for t in times if t is not None]
    if len(seq) < len(times):
        return False, "a timeline entry has an unparseable timestamp — use ISO-8601 (e.g. 2026-12-14T09:05:00Z)"
    if any(seq[i] > seq[i + 1] for i in range(len(seq) - 1)):
        return False, "timeline is not in chronological order — sort events oldest-first"
    return True, "timeline reconstructed: >=6 ordered events including initial access, detection and containment"


def check_root_cause(sub):
    rca = sub.get("root_cause_analysis") or {}
    whys = rca.get("whys") or []
    if not isinstance(whys, list) or len([w for w in whys if gather_text(w).strip()]) < 4:
        return False, "root_cause_analysis.whys must be a 5-whys chain of at least 4 non-empty steps"
    cause = norm(rca.get("root_cause"))
    if "upload" not in cause or not any(t in cause for t in RC_CAUSE_TERMS):
        return False, ("root_cause_analysis.root_cause must name the unauthenticated file-upload flaw "
                       "AND tie it to the unpatched version (CVE-2026-48155 / ParcelTrack 2.3.1 -> 2.3.4)")
    symptom = norm(rca.get("symptom"))
    if not any(t in symptom for t in RC_SYMPTOM_TERMS):
        return False, "root_cause_analysis.symptom must name a symptom (the web shell / the C2 beacon) to distinguish it from the cause"
    chain = gather_text(whys)
    if not any(t in chain for t in RC_SYMPTOM_TERMS):
        return False, "the whys chain should start at the observed symptom (web shell / beacon) and drill down"
    if not any(t in chain for t in RC_CAUSE_TERMS):
        return False, "the whys chain must bottom out at the root cause (the upload flaw / the missing patch)"
    return True, "5-whys chain drills from symptom to the unauthenticated-upload root cause (CVE-2026-48155)"


def check_impact(sub):
    m = sub.get("metrics") or {}
    dwell = to_float(m.get("dwell_time_hours"))
    if dwell is None or not (DWELL_RANGE[0] <= dwell <= DWELL_RANGE[1]):
        return False, ("metrics.dwell_time_hours is wrong — measure first malicious activity "
                       "(2026-12-11T03:14) to detection (2026-12-14T08:40); expect ~77 h")
    contain = to_float(m.get("time_to_contain_minutes"))
    if contain is None or not (CONTAIN_RANGE[0] <= contain <= CONTAIN_RANGE[1]):
        return False, ("metrics.time_to_contain_minutes is wrong — detection (08:40) to containment "
                       "(09:05) = 25 min")
    impact_text = gather_text(sub.get("impact"))
    if len(impact_text.strip()) < 40:
        return False, "impact section is too thin — quantify confidentiality / integrity / availability impact"
    dims = 0
    if any(t in impact_text for t in ("customer", "database", "db ", "credential", "pii", "record", "config.php")):
        dims += 1  # confidentiality
    if any(t in impact_text for t in ("rootkit", "rebuild", "integrity", "os ", "tamper")):
        dims += 1  # integrity
    if any(t in impact_text for t in ("downtime", "offline", "availability", "outage", "portal was")):
        dims += 1  # availability
    if dims < 2:
        return False, "impact must cover at least two of confidentiality / integrity / availability with concrete detail"
    return True, "impact quantified (dwell ~77 h, contain 25 min) and covers >=2 impact dimensions"


def check_remediation(sub):
    plan = sub.get("remediation_plan") or []
    if not isinstance(plan, list) or len(plan) < 4:
        return False, "remediation_plan must be a list of at least 4 actions"
    has_root, has_detect, has_prevent = False, False, False
    for r in plan:
        if not isinstance(r, dict):
            return False, "each remediation item must be an object"
        for field in ("action", "owner", "priority", "category", "addresses"):
            if not str(r.get(field) or "").strip():
                return False, f"a remediation item is missing '{field}' (every action needs action/owner/priority/category/addresses)"
        if norm(r.get("priority")) not in VALID_PRIORITIES:
            return False, f"priority '{r.get('priority')}' not in the catalog (P1/P2/P3 or critical/high/medium/low)"
        cat = norm(r.get("category"))
        if cat not in VALID_CATEGORIES:
            return False, f"category '{r.get('category')}' not in the catalog (see 08_postmortem_catalog.md)"
        act = norm(r.get("action"))
        if cat == "root_cause" and any(t in act for t in ("patch", "upgrade", "2.3.4", "upload")):
            has_root = True
        if cat == "detection":
            has_detect = True
        if cat in ("prevention", "process", "hardening"):
            has_prevent = True
    if not has_root:
        return False, "remediation_plan needs a root_cause action that patches/upgrades ParcelTrack (to 2.3.4) or removes the upload vector"
    if not has_detect:
        return False, "remediation_plan needs at least one 'detection' action (turn the incident's IOCs into lasting detections)"
    if not has_prevent:
        return False, "remediation_plan needs a preventive/process/hardening action (stop the class of problem, not just this instance)"
    return True, "remediation plan is prioritised, owned, and maps root-cause + detection + preventive actions to the incident"


def check_capstone(sub, results):
    prereqs = ["report", "timeline", "root_cause", "impact", "remediation"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    worked = nonempty_strings(sub.get("what_worked"))
    didnt = nonempty_strings(sub.get("what_didnt"))
    if len(worked) < 2:
        return False, "what_worked must list at least 2 things the response got right"
    if len(didnt) < 2:
        return False, "what_didnt must list at least 2 gaps/failures (as process/system gaps)"
    doc = gather_text(sub)
    for pat in BLAME_PATTERNS:
        if re.search(pat, doc):
            return False, ("post-mortems are blameless — remove individual-blaming language and reframe as a "
                           "process or system gap")
    lessons = nonempty_strings(sub.get("lessons_learned"))
    if len(lessons) < 2:
        return False, "lessons_learned must contain at least 2 durable lessons"
    dist_text = gather_text(sub.get("distribution"))
    dist_items = sub.get("distribution")
    if not isinstance(dist_items, list) or len(nonempty_strings(dist_items)) < 2:
        return False, "distribution must name at least 2 audiences (who receives the report)"
    exec_aud = any(t in dist_text for t in ("exec", "leadership", "management", "board", "cio", "ciso"))
    tech_aud = any(t in dist_text for t in ("technical", "soc", "engineer", "ir team", "it ", "security team"))
    if not (exec_aud and tech_aud):
        return False, "distribution should reach BOTH a leadership audience and a technical audience"
    return True, "post-mortem complete: blameless retro, lessons captured, and a tiered distribution list"


# ---------------------------------------------------------------------------
# Serving
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M12 post-mortem reporting grader\n"
        "  GET  /intake            list the closed-incident artifacts\n"
        "  GET  /intake/<name>     read one artifact\n"
        "  POST /grade             validate postmortem.json -> flags\n",
        mimetype="text/plain",
    )


@app.get("/intake")
def intake_list():
    try:
        names = sorted(f for f in os.listdir(DATA_DIR) if not f.startswith("."))
    except FileNotFoundError:
        names = []
    return jsonify({"artifacts": names})


@app.get("/intake/<name>")
def intake_get(name):
    path = os.path.join(DATA_DIR, os.path.basename(name))
    if not os.path.isfile(path):
        return Response("not found\n", status=404, mimetype="text/plain")
    with open(path, encoding="utf-8") as f:
        return Response(f.read(), mimetype="text/plain")


@app.post("/grade")
def grade():
    try:
        sub = request.get_json(force=True) or {}
    except Exception:
        return jsonify({"error": "body must be valid JSON"}), 400

    results = {
        "report": check_report(sub),
        "timeline": check_timeline(sub),
        "root_cause": check_root_cause(sub),
        "impact": check_impact(sub),
        "remediation": check_remediation(sub),
    }
    results["capstone"] = check_capstone(sub, results)

    order = ["report", "timeline", "root_cause", "impact", "remediation", "capstone"]
    checks = []
    score = 0
    for name in order:
        passed, detail = results[name]
        if passed:
            score += 1
        checks.append({
            "check": name,
            "pass": passed,
            "detail": detail,
            "flag": FLAGS[name] if passed else None,
        })
    return jsonify({"score": score, "max_score": len(order), "checks": checks})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

#!/usr/bin/env python3
"""
IR-200 Module 01 — Incident Response Overview
Deterministic triage grader for the Northwind Trading worklist.

Serves the sample telemetry and a /grade endpoint that validates a submission
against the NIST SP 800-61 answer key and returns one flag per passed check.

No external dependencies beyond Flask. Runs fully offline.
"""
import json
import os
from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/data")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer key (NIST SP 800-61 terminology)
# ---------------------------------------------------------------------------
KEY_CLASSIFICATION = {
    "obs-01": "incident", "obs-02": "incident", "obs-03": "incident",
    "obs-04": "incident", "obs-05": "incident", "obs-06": "incident",
    "obs-07": "event", "obs-08": "event", "obs-09": "event", "obs-10": "event",
}

# Attack vector per incident observation (NIST SP 800-61r2 vectors).
KEY_VECTORS = {
    "obs-01": "attrition", "obs-02": "attrition", "obs-03": "web",
    "obs-04": "email", "obs-05": "email", "obs-06": "email",
}
VALID_VECTORS = {
    "external", "attrition", "web", "email",
    "impersonation", "improper_usage", "loss_or_theft", "other",
}

KEY_IMPACT = {
    "functional_impact": "medium",            # none|low|medium|high
    "information_impact": "proprietary_breach",  # none|privacy_breach|proprietary_breach|integrity_loss
    "recoverability": "supplemented",         # regular|supplemented|extended|not_recoverable
}

KEY_LIFECYCLE = {
    "act-1": "preparation",
    "act-2": "detection_and_analysis",
    "act-3": "containment_eradication_recovery",
    "act-4": "containment_eradication_recovery",
    "act-5": "post_incident_activity",
    "act-6": "detection_and_analysis",
}

KEY_EARLIEST = "obs-04"
KEY_ORDER = ["obs-04", "obs-05", "obs-06", "obs-01", "obs-02", "obs-03"]
KEY_PRIORITY_HOST = "win-fin01"

FLAGS = {
    "classification": "FLAG{events_vs_incidents}",
    "vectors": "FLAG{vectors_mapped}",
    "impact": "FLAG{impact_rated}",
    "lifecycle": "FLAG{lifecycle_mapped}",
    "timeline": "FLAG{timeline_reconstructed}",
    "capstone": "FLAG{incident_declared}",
}


def norm(v):
    # Lowercase/trim and fold spaces to underscores. Hyphens are preserved so
    # observation ids like "obs-04" survive; phase/value keys use underscores.
    return str(v).strip().lower().replace(" ", "_") if v is not None else ""


# ---------------------------------------------------------------------------
# Checks — each returns (passed: bool, detail: str)
# ---------------------------------------------------------------------------
def check_classification(sub):
    got = {k: norm(v) for k, v in (sub.get("classification") or {}).items()}
    wrong = [k for k, v in KEY_CLASSIFICATION.items() if got.get(k) != v]
    missing = [k for k in KEY_CLASSIFICATION if k not in got]
    if missing:
        return False, f"missing classification for: {', '.join(sorted(missing))}"
    if wrong:
        return False, f"{len(wrong)} observation(s) classified incorrectly"
    return True, "all 10 observations correctly split into events vs incidents"


def check_vectors(sub):
    got = {k: norm(v) for k, v in (sub.get("attack_vectors") or {}).items()}
    bad_val = [k for k, v in got.items() if v not in VALID_VECTORS]
    if bad_val:
        return False, f"invalid NIST attack-vector value for: {', '.join(sorted(bad_val))}"
    missing = [k for k in KEY_VECTORS if k not in got]
    if missing:
        return False, f"missing attack vector for incident(s): {', '.join(sorted(missing))}"
    wrong = [k for k, v in KEY_VECTORS.items() if got.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} incident(s) mapped to the wrong attack vector"
    return True, "all six incident observations mapped to the correct NIST attack vector"


def check_impact(sub):
    got = {k: norm(v) for k, v in (sub.get("impact") or {}).items()}
    wrong = [k for k, v in KEY_IMPACT.items() if got.get(k) != v]
    if wrong:
        return False, f"incorrect impact rating(s): {', '.join(sorted(wrong))}"
    return True, "functional, information and recoverability impact all rated per NIST"


def check_lifecycle(sub):
    got = {k: norm(v) for k, v in (sub.get("lifecycle") or {}).items()}
    missing = [k for k in KEY_LIFECYCLE if k not in got]
    if missing:
        return False, f"missing lifecycle mapping for: {', '.join(sorted(missing))}"
    wrong = [k for k, v in KEY_LIFECYCLE.items() if got.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} action(s) mapped to the wrong lifecycle phase"
    return True, "all six responder actions mapped to the correct NIST phase"


def check_timeline(sub):
    tl = sub.get("timeline") or {}
    earliest = norm(tl.get("earliest_indicator"))
    order = [norm(x) for x in (tl.get("ordered") or [])]
    if earliest != KEY_EARLIEST:
        return False, "earliest_indicator is wrong — the first alert is not time-zero"
    if order != KEY_ORDER:
        return False, "ordered timeline is not the correct first-seen chronology"
    return True, "earliest indicator identified and the six incidents ordered correctly"


def check_capstone(sub, results):
    prereqs = ["classification", "vectors", "impact", "lifecycle", "timeline"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    dec = sub.get("declaration") or {}
    if dec.get("declare") not in (True, "true", "True"):
        return False, "set declaration.declare = true to formally declare the incident"
    if norm(dec.get("highest_priority_host")) != KEY_PRIORITY_HOST:
        return False, "highest_priority_host is wrong — which host has active, ongoing data loss?"
    return True, "incident declared and the highest-priority host correctly prioritised"


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M01 triage grader\n"
        "  GET  /observations      the triage worklist\n"
        "  GET  /actions           responder actions for the lifecycle exercise\n"
        "  GET  /logs/<name>       raw telemetry (auth.log, apache_access.log, ...)\n"
        "  POST /grade             validate submission.json -> flags\n",
        mimetype="text/plain",
    )


@app.get("/observations")
def observations():
    with open(os.path.join(DATA_DIR, "observations.json")) as f:
        return Response(f.read(), mimetype="application/json")


@app.get("/actions")
def actions():
    with open(os.path.join(DATA_DIR, "responder_actions.json")) as f:
        return Response(f.read(), mimetype="application/json")


@app.get("/logs/<name>")
def logs(name):
    safe = os.path.basename(name)
    path = os.path.join(DATA_DIR, safe)
    if not os.path.isfile(path):
        return Response("not found\n", status=404, mimetype="text/plain")
    with open(path) as f:
        return Response(f.read(), mimetype="text/plain")


@app.post("/grade")
def grade():
    try:
        sub = request.get_json(force=True) or {}
    except Exception:
        return jsonify({"error": "body must be valid JSON"}), 400

    results = {}
    results["classification"] = check_classification(sub)
    results["vectors"] = check_vectors(sub)
    results["impact"] = check_impact(sub)
    results["lifecycle"] = check_lifecycle(sub)
    results["timeline"] = check_timeline(sub)
    results["capstone"] = check_capstone(sub, results)

    order = ["classification", "vectors", "impact", "lifecycle", "timeline", "capstone"]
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

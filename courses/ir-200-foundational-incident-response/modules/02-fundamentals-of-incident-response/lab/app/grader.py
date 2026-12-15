#!/usr/bin/env python3
"""
IR-200 Module 02 — Fundamentals of Incident Response
Deterministic grader for the Vega Dynamics (VEGA-IR-2026-0147) scenario.

Serves the scenario artifacts and a /grade endpoint that validates a submission
against the answer key (framework crosswalk, PICERL phase mapping, RACI role
assignment, team/staffing model, escalation authority, activation decision) and
returns one flag per passed check.

No external dependencies beyond Flask. Runs fully offline.
"""
import json
import os
from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/data")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer key
# ---------------------------------------------------------------------------
# Exercise 1a — SANS PICERL step -> NIST SP 800-61 phase
KEY_CROSSWALK_NIST = {
    "preparation": "preparation",
    "identification": "detection_and_analysis",
    "containment": "containment_eradication_recovery",
    "eradication": "containment_eradication_recovery",
    "recovery": "containment_eradication_recovery",
    "lessons_learned": "post_incident_activity",
}
VALID_NIST = set(KEY_CROSSWALK_NIST.values())

# Exercise 1b — SANS PICERL step -> CREST phase
KEY_CROSSWALK_CREST = {
    "preparation": "prepare",
    "identification": "respond",
    "containment": "respond",
    "eradication": "respond",
    "recovery": "respond",
    "lessons_learned": "follow_up",
}
VALID_CREST = set(KEY_CROSSWALK_CREST.values())

# Exercise 2 — responder action -> SANS PICERL step
KEY_PICERL = {
    "act-1": "preparation",
    "act-2": "identification",
    "act-3": "identification",
    "act-4": "containment",
    "act-5": "eradication",
    "act-6": "recovery",
    "act-7": "lessons_learned",
    "act-8": "lessons_learned",
}
VALID_PICERL = set(KEY_CROSSWALK_NIST.keys())

# Exercise 3 — responder action -> Responsible role (RACI "R")
KEY_ROLES = {
    "act-1": "incident_manager",
    "act-2": "soc_analyst",
    "act-3": "forensic_analyst",
    "act-4": "system_admin",
    "act-5": "forensic_analyst",
    "act-6": "system_admin",
    "act-7": "incident_manager",
    "act-8": "soc_analyst",
}
VALID_ROLES = {
    "incident_manager", "soc_analyst", "forensic_analyst", "threat_intel",
    "system_admin", "legal_counsel", "comms_lead", "executive_sponsor",
}

# Exercise 4 — team and staffing model
KEY_TEAM_MODEL = "central"
KEY_STAFFING_MODEL = "partially_outsourced"

# Exercise 5 — escalation decision -> owning role, plus regulatory facts
KEY_ESCALATION = {
    "esc-1": "incident_manager",
    "esc-2": "executive_sponsor",
    "esc-3": "legal_counsel",
    "esc-4": "comms_lead",
}
KEY_REGULATOR_REQUIRED = True
KEY_DEADLINE_HOURS = 72

# Exercise 6 — activation (capstone)
KEY_ACTIVATE = True
KEY_COMMANDER = "incident_manager"
KEY_ACCOUNTABLE = "incident_manager"

FLAGS = {
    "crosswalk": "FLAG{frameworks_crosswalked}",
    "picerl": "FLAG{actions_phase_mapped}",
    "roles": "FLAG{raci_owners_assigned}",
    "team_model": "FLAG{team_and_staffing_selected}",
    "escalation": "FLAG{decision_authority_located}",
    "activation": "FLAG{ir_team_activated}",
}


def norm(v):
    # Lowercase/trim and fold spaces to underscores. Hyphens preserved so ids
    # like "act-1"/"esc-1" survive; phase/role values use underscores.
    return str(v).strip().lower().replace(" ", "_") if v is not None else ""


def as_bool(v):
    return norm(v) in ("true", "yes", "1") or v is True


# ---------------------------------------------------------------------------
# Checks — each returns (passed: bool, detail: str)
# ---------------------------------------------------------------------------
def check_crosswalk(sub):
    cw = sub.get("crosswalk") or {}
    nist = {norm(k): norm(v) for k, v in (cw.get("sans_to_nist") or {}).items()}
    crest = {norm(k): norm(v) for k, v in (cw.get("sans_to_crest") or {}).items()}

    missing = [k for k in KEY_CROSSWALK_NIST if k not in nist] + \
              [k for k in KEY_CROSSWALK_CREST if k not in crest]
    if missing:
        return False, f"missing crosswalk entries for: {', '.join(sorted(set(missing)))}"
    bad = [v for v in nist.values() if v not in VALID_NIST]
    if bad:
        return False, f"invalid NIST phase value(s): {', '.join(sorted(set(bad)))}"
    bad = [v for v in crest.values() if v not in VALID_CREST]
    if bad:
        return False, f"invalid CREST phase value(s): {', '.join(sorted(set(bad)))}"
    wrong = [k for k, v in KEY_CROSSWALK_NIST.items() if nist.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} SANS step(s) mapped to the wrong NIST phase"
    wrong = [k for k, v in KEY_CROSSWALK_CREST.items() if crest.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} SANS step(s) mapped to the wrong CREST phase"
    return True, "all six SANS steps aligned to the correct NIST and CREST phases"


def check_picerl(sub):
    got = {norm(k): norm(v) for k, v in (sub.get("picerl") or {}).items()}
    missing = [k for k in KEY_PICERL if k not in got]
    if missing:
        return False, f"missing PICERL step for: {', '.join(sorted(missing))}"
    bad = [k for k, v in got.items() if v not in VALID_PICERL]
    if bad:
        return False, f"invalid PICERL step value for: {', '.join(sorted(bad))}"
    wrong = [k for k, v in KEY_PICERL.items() if got.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} action(s) mapped to the wrong PICERL step"
    return True, "all eight responder actions mapped to the correct PICERL step"


def check_roles(sub):
    got = {norm(k): norm(v) for k, v in (sub.get("roles") or {}).items()}
    missing = [k for k in KEY_ROLES if k not in got]
    if missing:
        return False, f"missing Responsible role for: {', '.join(sorted(missing))}"
    bad = [k for k, v in got.items() if v not in VALID_ROLES]
    if bad:
        return False, f"invalid role value for: {', '.join(sorted(bad))}"
    wrong = [k for k, v in KEY_ROLES.items() if got.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} action(s) assigned to the wrong Responsible role"
    return True, "all eight actions assigned to the correct Responsible role"


def check_team_model(sub):
    tm = sub.get("team_model") or {}
    team = norm(tm.get("team_model"))
    staffing = norm(tm.get("staffing_model"))
    if team != KEY_TEAM_MODEL:
        return False, "team_model is wrong — count the logical teams, not the sites"
    if staffing != KEY_STAFFING_MODEL:
        return False, "staffing_model is wrong — who supplies the forensic responders?"
    return True, "team model (central) and staffing model (partially outsourced) correct"


def check_escalation(sub):
    esc = sub.get("escalation") or {}
    owners = {norm(k): norm(v) for k, v in (esc.get("owners") or {}).items()}
    missing = [k for k in KEY_ESCALATION if k not in owners]
    if missing:
        return False, f"missing decision owner for: {', '.join(sorted(missing))}"
    bad = [k for k, v in owners.items() if v not in VALID_ROLES]
    if bad:
        return False, f"invalid role value for: {', '.join(sorted(bad))}"
    wrong = [k for k, v in KEY_ESCALATION.items() if owners.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} decision(s) assigned to the wrong owner"
    if as_bool(esc.get("regulator_notification_required")) != KEY_REGULATOR_REQUIRED:
        return False, "regulator_notification_required is wrong — EU PII was exposed"
    try:
        hours = int(esc.get("notification_deadline_hours"))
    except (TypeError, ValueError):
        return False, "notification_deadline_hours must be a number"
    if hours != KEY_DEADLINE_HOURS:
        return False, "notification_deadline_hours is wrong — check the GDPR breach clock"
    return True, "all four decisions owned correctly; GDPR 72h notification identified"


def check_activation(sub, results):
    prereqs = ["crosswalk", "picerl", "roles", "team_model", "escalation"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    act = sub.get("activation") or {}
    if as_bool(act.get("activate")) != KEY_ACTIVATE:
        return False, "set activation.activate = true to activate the IR team"
    if norm(act.get("incident_commander")) != KEY_COMMANDER:
        return False, "incident_commander is wrong — who owns the incident end-to-end?"
    if norm(act.get("team_model")) != KEY_TEAM_MODEL:
        return False, "activation.team_model must match the model selected in check 4"
    if norm(act.get("accountable_role")) != KEY_ACCOUNTABLE:
        return False, "accountable_role is wrong — exactly one A owns the whole incident"
    return True, "IR team activated with the correct commander, model and accountable owner"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M02 grader — Vega Dynamics (VEGA-IR-2026-0147)\n"
        "  GET  /incident         the incident ticket (markdown)\n"
        "  GET  /actions          responder actions to phase-map and assign\n"
        "  GET  /frameworks       NIST/SANS/CREST phases + valid choices\n"
        "  GET  /escalation       decision points + regulatory questions\n"
        "  GET  /org              organisation profile (team/staffing model)\n"
        "  GET  /stakeholders     stakeholder roster (roles + authority)\n"
        "  GET  /alerts           raw SIEM alert feed (jsonl)\n"
        "  POST /grade            validate submission.json -> flags\n",
        mimetype="text/plain",
    )


def _serve(fname, mime):
    path = os.path.join(DATA_DIR, fname)
    if not os.path.isfile(path):
        return Response("not found\n", status=404, mimetype="text/plain")
    with open(path) as f:
        return Response(f.read(), mimetype=mime)


@app.get("/incident")
def incident():
    return _serve("incident_ticket.md", "text/markdown")


@app.get("/actions")
def actions():
    return _serve("actions.json", "application/json")


@app.get("/frameworks")
def frameworks():
    return _serve("frameworks.json", "application/json")


@app.get("/escalation")
def escalation():
    return _serve("escalation.json", "application/json")


@app.get("/org")
def org():
    return _serve("org_profile.txt", "text/plain")


@app.get("/stakeholders")
def stakeholders():
    return _serve("stakeholders.csv", "text/csv")


@app.get("/alerts")
def alerts():
    return _serve("alerts.jsonl", "application/x-ndjson")


@app.post("/grade")
def grade():
    try:
        sub = request.get_json(force=True) or {}
    except Exception:
        return jsonify({"error": "body must be valid JSON"}), 400

    results = {}
    results["crosswalk"] = check_crosswalk(sub)
    results["picerl"] = check_picerl(sub)
    results["roles"] = check_roles(sub)
    results["team_model"] = check_team_model(sub)
    results["escalation"] = check_escalation(sub)
    results["activation"] = check_activation(sub, results)

    order = ["crosswalk", "picerl", "roles", "team_model", "escalation", "activation"]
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

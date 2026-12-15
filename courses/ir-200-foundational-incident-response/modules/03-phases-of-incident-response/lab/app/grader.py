#!/usr/bin/env python3
"""
IR-200 Module 03 - Phases of Incident Response
Deterministic grader for the Harborview Logistics ransomware intrusion.

Walks a single incident through all four NIST SP 800-61 phases:
  1 Preparation review, 2 Detection & Analysis, 3 Containment,
  4 Eradication, 5 Recovery, 6 Post-Incident Activity (capstone).

Serves the incident artifacts and a /grade endpoint that validates a
submission against the answer key and returns one flag per passed check.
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
KEY_PREP_ENABLER = {"vpn_mfa", "p5"}          # missing MFA on the VPN = initial access
KEY_PREP_BLOCKER = {"offline_backups", "p6"}   # online/untested backups = recovery blocker

KEY_DET_SOURCE = "edr"
KEY_DET_TECH = "t1078"                          # Valid Accounts (stolen VPN credentials)
KEY_DET_PZERO = "ws-ops07"
KEY_DET_SCOPE = {"dc01", "fs01", "ws-ops07"}    # bkp01/ws-hr03 are NOT confirmed compromised

KEY_CONTAIN = {"ws-ops07": "isolate", "fs01": "isolate",
               "dc01": "isolate", "ws-hr03": "monitor"}
KEY_EVIDENCE_RISK = "power_off"                 # pulling power destroys volatile (RAM) evidence

KEY_PERSISTENCE = {"f1", "f2", "f3", "f4", "f5", "f6"}  # f7-f10 are legitimate
KEY_CRED_ACTION = "reset_krbtgt_twice"          # DA + DC compromised -> double krbtgt reset

KEY_RECOVERY_ORDER = ["dc01", "fs01", "ws-ops07"]       # trust anchor, then by criticality
KEY_RECONNECT_GATE = "persistence_removed_and_credentials_reset"

KEY_LIFECYCLE = {
    "act-1": "preparation",
    "act-2": "detection_and_analysis",
    "act-3": "detection_and_analysis",
    "act-4": "containment_eradication_recovery",
    "act-5": "containment_eradication_recovery",
    "act-6": "containment_eradication_recovery",
    "act-7": "post_incident_activity",
    "act-8": "post_incident_activity",
}
KEY_DWELL = {80, 81, 82}                         # 01:12 -> 02:33 ~ 81 min
KEY_IMPROVEMENTS = {"vpn_mfa", "offline_backups"}

FLAGS = {
    "preparation": "FLAG{preparation_reviewed}",
    "detection": "FLAG{detection_and_analysis}",
    "containment": "FLAG{containment_chosen}",
    "eradication": "FLAG{threat_eradicated}",
    "recovery": "FLAG{recovery_sequenced}",
    "capstone": "FLAG{lessons_learned}",
}


def norm(v):
    return str(v).strip().lower().replace(" ", "_") if v is not None else ""


def normset(seq):
    return {norm(x) for x in (seq or [])}


# ---------------------------------------------------------------------------
# Checks -> (passed, detail)
# ---------------------------------------------------------------------------
def check_preparation(sub):
    p = sub.get("preparation") or {}
    enabler = norm(p.get("initial_access_enabler"))
    blocker = norm(p.get("recovery_blocker"))
    if enabler not in KEY_PREP_ENABLER:
        return False, "initial_access_enabler wrong - which missing control let the attacker log in?"
    if blocker not in KEY_PREP_BLOCKER:
        return False, "recovery_blocker wrong - which missing control most raises recoverability effort?"
    return True, "both preparation gaps identified (missing VPN MFA and offline/tested backups)"


def check_detection(sub):
    d = sub.get("detection") or {}
    if norm(d.get("source")) != KEY_DET_SOURCE:
        return False, "detection.source wrong - which tool actually paged the on-call analyst?"
    if norm(d.get("initial_access_technique")) != KEY_DET_TECH:
        return False, "initial_access_technique wrong - how did the attacker first get in?"
    if norm(d.get("patient_zero")) != KEY_DET_PZERO:
        return False, "patient_zero wrong - which host shows the earliest attacker activity?"
    if normset(d.get("scope")) != KEY_DET_SCOPE:
        return False, "scope wrong - list exactly the confirmed-compromised hosts (no more, no fewer)"
    return True, "detection source, initial-access technique, patient zero and scope all correct"


def check_containment(sub):
    c = sub.get("containment") or {}
    strat = {norm(k): norm(v) for k, v in (c.get("strategy") or {}).items()}
    missing = [h for h in KEY_CONTAIN if h not in strat]
    if missing:
        return False, f"missing containment strategy for: {', '.join(sorted(missing))}"
    wrong = [h for h, v in KEY_CONTAIN.items() if strat.get(h) != v]
    if wrong:
        return False, f"{len(wrong)} host(s) given the wrong containment strategy"
    if norm(c.get("evidence_risk_action")) != KEY_EVIDENCE_RISK:
        return False, "evidence_risk_action wrong - which action would destroy volatile memory evidence?"
    return True, "containment strategy correct per host and the evidence-destroying action identified"


def check_eradication(sub):
    e = sub.get("eradication") or {}
    if normset(e.get("persistence")) != KEY_PERSISTENCE:
        return False, "persistence set wrong - select only attacker-introduced footholds, leave legitimate items"
    if norm(e.get("credential_action")) != KEY_CRED_ACTION:
        return False, "credential_action wrong - a domain admin and a DC were compromised; what must you reset?"
    return True, "all attacker persistence selected and the correct credential reset chosen"


def check_recovery(sub):
    r = sub.get("recovery") or {}
    order = [norm(x) for x in (r.get("order") or [])]
    if order != KEY_RECOVERY_ORDER:
        return False, "recovery order wrong - restore the trust anchor first, then by business criticality"
    if norm(r.get("reconnect_gate")) != KEY_RECONNECT_GATE:
        return False, "reconnect_gate wrong - what must be true before a host rejoins the network?"
    return True, "recovery order and the reconnect gate are correct"


def check_capstone(sub, results):
    prereqs = ["preparation", "detection", "containment", "eradication", "recovery"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    pi = sub.get("post_incident") or {}
    life = {norm(k): norm(v) for k, v in (pi.get("lifecycle") or {}).items()}
    missing = [k for k in KEY_LIFECYCLE if k not in life]
    if missing:
        return False, f"missing lifecycle phase for: {', '.join(sorted(missing))}"
    wrong = [k for k, v in KEY_LIFECYCLE.items() if life.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} action(s) mapped to the wrong NIST phase"
    try:
        dwell = int(pi.get("dwell_time_minutes"))
    except (TypeError, ValueError):
        return False, "dwell_time_minutes must be a whole number of minutes"
    if dwell not in KEY_DWELL:
        return False, "dwell_time_minutes wrong - measure earliest indicator to detection"
    if normset(pi.get("top_two_improvements")) != KEY_IMPROVEMENTS:
        return False, "top_two_improvements wrong - name the two that map to the gaps that mattered"
    return True, "lifecycle mapped, dwell time correct, and the two key improvements identified"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M03 phases grader\n"
        "  GET  /inventory     asset inventory (hosts, criticality)\n"
        "  GET  /preparation   preparation posture checklist\n"
        "  GET  /findings      forensic findings for the eradication exercise\n"
        "  GET  /actions       responder actions for the lifecycle exercise\n"
        "  GET  /reference     accepted answer tokens and phase definitions\n"
        "  GET  /logs/<name>   raw telemetry (vpn.log, sysmon.jsonl, ...)\n"
        "  POST /grade         validate submission.json -> flags\n",
        mimetype="text/plain",
    )


def _serve(name, mime):
    with open(os.path.join(DATA_DIR, name)) as f:
        return Response(f.read(), mimetype=mime)


@app.get("/inventory")
def inventory():
    return _serve("asset_inventory.csv", "text/csv")


@app.get("/preparation")
def preparation():
    return _serve("preparation_checklist.md", "text/markdown")


@app.get("/findings")
def findings():
    return _serve("forensic_findings.json", "application/json")


@app.get("/actions")
def actions():
    return _serve("responder_actions.json", "application/json")


@app.get("/reference")
def reference():
    return _serve("phases_reference.json", "application/json")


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

    results = {
        "preparation": check_preparation(sub),
        "detection": check_detection(sub),
        "containment": check_containment(sub),
        "eradication": check_eradication(sub),
        "recovery": check_recovery(sub),
    }
    results["capstone"] = check_capstone(sub, results)

    order = ["preparation", "detection", "containment",
             "eradication", "recovery", "capstone"]
    checks, score = [], 0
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

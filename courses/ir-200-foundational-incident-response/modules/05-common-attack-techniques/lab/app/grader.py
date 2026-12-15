#!/usr/bin/env python3
"""
IR-200 Module 05 - Common Attack Techniques
Deterministic grader for the Northwind Trading intrusion (2026-11-18).

IR-200 is a defensive course: the "attack" here is telemetry you interpret.
You identify each common technique in the data and map it to MITRE ATT&CK,
then assemble the whole chain.

Checks:
  1 triage               opportunistic vs targeted across five alerts
  2 initial_access       phishing delivery + ATT&CK ID + patient zero
  3 credential_access    LSASS dumping technique + host + method
  4 lateral_persistence  lateral-movement technique + persistence mechanisms
  5 c2                    beaconing channel + interval + C2 domain
  6 exfil                 exfiltration technique + destination
  7 killchain (capstone) order the six techniques + classify the campaign

Serves the artifacts and a /grade endpoint that validates a submission
against the answer key and returns one flag per passed check. No external
dependencies beyond Flask. Runs fully offline.
"""
import json
import os
from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/data")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer key
# ---------------------------------------------------------------------------
KEY_TRIAGE = {
    "inc-1": "opportunistic",
    "inc-2": "targeted",
    "inc-3": "opportunistic",
    "inc-4": "opportunistic",
    "inc-5": "targeted",
}

KEY_IA_TECH = {"t1566.001", "t1566"}        # Spearphishing Attachment
KEY_IA_DELIVERY = "attachment"
KEY_IA_PZERO = "ws-fin04"                    # the only recipient that executed the .docm

KEY_CA_TECH = {"t1003.001", "t1003"}         # LSASS Memory
KEY_CA_HOST = "ws-fin04"
KEY_CA_METHOD = {"comsvcs_minidump", "lsass_dump", "minidump"}

KEY_LAT_TECH = {"t1021.001", "t1021", "rdp"}  # Remote Desktop Protocol
KEY_PERSIST = {"t1547.001", "t1053.005"}      # Run key + scheduled task

KEY_C2_TECH = {"t1071.001", "t1071"}          # Web Protocols
KEY_C2_DOMAIN = "cdn-telemetry.example"
KEY_C2_INTERVAL = range(55, 66)               # ~60s beacon (jitter)

KEY_EXFIL_TECH = {"t1567.002", "t1567"}       # Exfil to Cloud Storage
KEY_EXFIL_DEST = "sync.filevault.example"

KEY_KILLCHAIN = ["t1566.001", "t1071.001", "t1003.001",
                 "t1547.001", "t1021.001", "t1567.002"]
KEY_CAMPAIGN = "targeted"

FLAGS = {
    "triage": "FLAG{opportunistic_vs_targeted}",
    "initial_access": "FLAG{phishing_identified}",
    "credential_access": "FLAG{creds_stolen_from_lsass}",
    "lateral_persistence": "FLAG{movement_and_footholds}",
    "c2": "FLAG{beacon_spotted}",
    "exfil": "FLAG{data_out_the_door}",
    "killchain": "FLAG{killchain_reconstructed}",
}


def norm(v):
    return str(v).strip().lower().replace(" ", "_") if v is not None else ""


def normset(seq):
    return {norm(x) for x in (seq or [])}


# ---------------------------------------------------------------------------
# Checks -> (passed, detail)
# ---------------------------------------------------------------------------
def check_triage(sub):
    t = {norm(k): norm(v) for k, v in (sub.get("triage") or {}).items()}
    missing = [k for k in KEY_TRIAGE if k not in t]
    if missing:
        return False, f"missing classification for: {', '.join(sorted(missing))}"
    wrong = [k for k, v in KEY_TRIAGE.items() if t.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} incident(s) classified wrong (opportunistic vs targeted)"
    return True, "all five alerts correctly split into opportunistic and targeted"


def check_initial_access(sub):
    ia = sub.get("initial_access") or {}
    if norm(ia.get("technique")) not in KEY_IA_TECH:
        return False, "technique wrong - how was the first payload delivered? (MITRE ID)"
    if norm(ia.get("delivery")) != KEY_IA_DELIVERY:
        return False, "delivery wrong - was it an attachment or a link?"
    if norm(ia.get("patient_zero")) != KEY_IA_PZERO:
        return False, "patient_zero wrong - three recipients got the mail; which host executed it?"
    return True, "spearphishing attachment (T1566.001) identified, patient zero ws-fin04"


def check_credential_access(sub):
    ca = sub.get("credential_access") or {}
    if norm(ca.get("technique")) not in KEY_CA_TECH:
        return False, "technique wrong - how were credentials stolen? (MITRE ID)"
    if norm(ca.get("target_host")) != KEY_CA_HOST:
        return False, "target_host wrong - where was the credential store dumped?"
    if norm(ca.get("method")) not in KEY_CA_METHOD:
        return False, "method wrong - which LOLBin dumped lsass? (see the rundll32 command line)"
    return True, "LSASS dumping via comsvcs.dll MiniDump (T1003.001) on ws-fin04"


def check_lateral_persistence(sub):
    lp = sub.get("lateral_and_persistence") or {}
    if norm(lp.get("lateral_technique")) not in KEY_LAT_TECH:
        return False, "lateral_technique wrong - how did the operator reach srv-app01? (MITRE ID)"
    if normset(lp.get("persistence")) != KEY_PERSIST:
        return False, "persistence set wrong - list BOTH autostart mechanisms the operator planted"
    return True, "lateral movement by RDP (T1021.001); persistence via Run key + scheduled task"


def check_c2(sub):
    c2 = sub.get("c2") or {}
    if norm(c2.get("technique")) not in KEY_C2_TECH:
        return False, "technique wrong - what protocol carried the beacon? (MITRE ID)"
    if norm(c2.get("c2_domain")) != KEY_C2_DOMAIN:
        return False, "c2_domain wrong - which destination shows regular, low-volume POSTs?"
    try:
        interval = int(c2.get("beacon_interval_seconds"))
    except (TypeError, ValueError):
        return False, "beacon_interval_seconds must be a whole number of seconds"
    if interval not in KEY_C2_INTERVAL:
        return False, "beacon_interval_seconds wrong - average the gaps between the POSTs (~1 min)"
    return True, "HTTPS web-protocol C2 beacon (T1071.001) to cdn-telemetry.example, ~60s"


def check_exfil(sub):
    ex = sub.get("exfil") or {}
    if norm(ex.get("technique")) not in KEY_EXFIL_TECH:
        return False, "technique wrong - where did the data go? (MITRE ID)"
    if norm(ex.get("destination")) != KEY_EXFIL_DEST:
        return False, "destination wrong - which host received the ~480 MB upload?"
    return True, "exfiltration to cloud storage (T1567.002) via sync.filevault.example"


def check_killchain(sub, results):
    prereqs = ["triage", "initial_access", "credential_access",
               "lateral_persistence", "c2", "exfil"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-6 first"
    kc = sub.get("killchain") or {}
    order = [norm(x) for x in (kc.get("order") or [])]
    if order != KEY_KILLCHAIN:
        return False, "order wrong - sort the six technique IDs by first-observed timestamp"
    if norm(kc.get("campaign_classification")) != KEY_CAMPAIGN:
        return False, "campaign_classification wrong - named victims + custom lure/infra = ?"
    return True, "kill chain ordered correctly and the campaign classified as targeted"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M05 common-attack-techniques grader\n"
        "  GET  /incidents    five alerts to classify (opportunistic vs targeted)\n"
        "  GET  /inventory    asset inventory (hosts, roles, criticality)\n"
        "  GET  /reference    accepted answer tokens + MITRE ATT&CK catalogue\n"
        "  GET  /alerts       EDR alerts\n"
        "  GET  /logs/<name>  raw telemetry (email_gateway.log, sysmon.jsonl, proxy.log, ...)\n"
        "  POST /grade        validate submission.json -> flags\n",
        mimetype="text/plain",
    )


def _serve(name, mime):
    with open(os.path.join(DATA_DIR, name)) as f:
        return Response(f.read(), mimetype=mime)


@app.get("/incidents")
def incidents():
    return _serve("incidents.json", "application/json")


@app.get("/inventory")
def inventory():
    return _serve("asset_inventory.csv", "text/csv")


@app.get("/reference")
def reference():
    return _serve("techniques_reference.json", "application/json")


@app.get("/alerts")
def alerts():
    return _serve("edr_alerts.jsonl", "application/x-ndjson")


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
        "triage": check_triage(sub),
        "initial_access": check_initial_access(sub),
        "credential_access": check_credential_access(sub),
        "lateral_persistence": check_lateral_persistence(sub),
        "c2": check_c2(sub),
        "exfil": check_exfil(sub),
    }
    results["killchain"] = check_killchain(sub, results)

    order = ["triage", "initial_access", "credential_access",
             "lateral_persistence", "c2", "exfil", "killchain"]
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

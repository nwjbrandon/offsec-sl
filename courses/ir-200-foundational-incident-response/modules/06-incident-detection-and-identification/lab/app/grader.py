#!/usr/bin/env python3
"""
IR-200 Module 06 — Incident Detection and Identification
Deterministic detection/triage grader for the Meridian Logistics telemetry.

Serves the multi-source telemetry (Sysmon, Windows Security, DNS, network
connection records, Linux auth) plus a SIEM alert queue, and a /grade endpoint
that validates a submission and returns one flag per passed check.

No external dependencies beyond Flask. Runs fully offline.
"""
import json
import os
from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/data")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer keys
# ---------------------------------------------------------------------------

# Exercise 1 — which log source natively carries the field you key on.
KEY_LOG_SOURCES = {
    "g1": "sysmon",
    "g2": "windows_security",
    "g3": "windows_security",
    "g4": "dns",
    "g5": "network_conn",
    "g6": "auth",
}
VALID_SOURCES = {"sysmon", "windows_security", "dns", "network_conn", "auth"}

# Exercise 2 — the event ids a correct detection should return (compared as sets).
KEY_DETECTIONS = {
    "det_office_spawns_encoded_ps": {"s-002"},
    "det_lsass_dump": {"s-008"},
    "det_kerberoast_rc4": {"w-003"},
}

# Exercise 3 — true positive vs false positive (benign) for each SIEM alert.
KEY_TRIAGE = {
    "a-001": "true_positive",
    "a-002": "false_positive",
    "a-003": "true_positive",
    "a-004": "true_positive",
    "a-005": "true_positive",
    "a-006": "false_positive",
    "a-007": "false_positive",
    "a-008": "false_positive",
    "a-009": "true_positive",
    "a-010": "false_positive",
}
VALID_VERDICTS = {"true_positive", "false_positive"}

# Exercise 5 — scope / identification capstone.
KEY_HOSTS = {"wkstn-07", "srv-file01"}
KEY_PATIENT_ZERO = "wkstn-07"
KEY_C2_DOMAIN = "cdn-sync-update.net"
KEY_C2_IP = "198.51.100.23"
KEY_LATERAL_ACCOUNT = "svc_fileadmin"
KEY_INITIAL_USER = "jmartin"
# attack_chain stage -> accepted ATT&CK technique id(s)
KEY_CHAIN = {
    "initial_access": {"t1566"},
    "execution": {"t1059.001", "t1059"},
    "command_and_control": {"t1071", "t1071.001"},
    "persistence": {"t1547.001", "t1547"},
    "credential_access": {"t1003.001", "t1003"},
    "lateral_movement": {"t1021.002", "t1021"},
    "exfiltration": {"t1041"},
}

FLAGS = {
    "log_sources": "FLAG{telemetry_sources_mapped}",
    "detections": "FLAG{detections_applied}",
    "triage": "FLAG{alerts_triaged}",
    "sigma": "FLAG{sigma_rule_authored}",
    "scope": "FLAG{incident_identified}",
}


def norm(v):
    return str(v).strip().lower() if v is not None else ""


def norm_id(v):
    return str(v).strip().lower()


def norm_account(v):
    v = norm(v)
    if "\\" in v:
        v = v.split("\\")[-1]
    if "@" in v:
        v = v.split("@")[0]
    return v


def norm_tech(v):
    return norm(v).replace(" ", "")


def norm_host(v):
    v = norm(v)
    # tolerate FQDN
    return v.split(".")[0] if v and not v.replace(".", "").isdigit() else v


# ---------------------------------------------------------------------------
# Checks — each returns (passed: bool, detail: str)
# ---------------------------------------------------------------------------
def check_log_sources(sub):
    got = {k: norm(v) for k, v in (sub.get("log_sources") or {}).items()}
    bad = [k for k, v in got.items() if v and v not in VALID_SOURCES]
    if bad:
        return False, f"invalid log-source value for: {', '.join(sorted(bad))}"
    missing = [k for k in KEY_LOG_SOURCES if k not in got or not got[k]]
    if missing:
        return False, f"missing a log source for: {', '.join(sorted(missing))}"
    wrong = [k for k, v in KEY_LOG_SOURCES.items() if got.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} goal(s) mapped to the wrong log source"
    return True, "all six detection goals mapped to the correct log source"


def check_detections(sub):
    got = sub.get("detections") or {}
    for name, key_set in KEY_DETECTIONS.items():
        if name not in got:
            return False, f"missing detection result for: {name}"
        ids = {norm_id(x) for x in (got.get(name) or [])}
        if ids != key_set:
            extra = ids - key_set
            miss = key_set - ids
            parts = []
            if miss:
                parts.append(f"missed {', '.join(sorted(miss))}")
            if extra:
                parts.append(f"false hit {', '.join(sorted(extra))}")
            return False, f"{name}: {'; '.join(parts)}"
    return True, "all three detections return exactly the right event ids"


def check_triage(sub):
    got = {k: norm(v) for k, v in (sub.get("triage") or {}).items()}
    bad = [k for k, v in got.items() if v and v not in VALID_VERDICTS]
    if bad:
        return False, f"invalid verdict (use true_positive/false_positive) for: {', '.join(sorted(bad))}"
    missing = [k for k in KEY_TRIAGE if k not in got or not got[k]]
    if missing:
        return False, f"missing triage verdict for: {', '.join(sorted(missing))}"
    wrong = [k for k, v in KEY_TRIAGE.items() if got.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} alert(s) triaged incorrectly (TP vs FP)"
    return True, "all ten SIEM alerts correctly triaged as true/false positive"


def check_sigma(sub):
    rule = sub.get("sigma_rule") or {}
    ls = {norm(k): v for k, v in (rule.get("logsource") or {}).items()}
    if norm(ls.get("product")) != "windows":
        return False, "sigma_rule.logsource.product must be 'windows'"
    if norm(ls.get("category")) != "process_creation":
        return False, "sigma_rule.logsource.category must be 'process_creation'"
    det = rule.get("detection") or {}
    parents = {norm(x) for x in (det.get("parent_image_endswith") or [])}
    if not ({"winword.exe", "excel.exe"} <= parents):
        return False, "detection.parent_image_endswith must include at least winword.exe and excel.exe"
    child = norm(det.get("child_image_endswith"))
    if not child.endswith("powershell.exe"):
        return False, "detection.child_image_endswith must target powershell.exe"
    cmd = norm(det.get("commandline_contains"))
    if cmd not in {"-enc", "-encodedcommand", "-e", "-ec"}:
        return False, "detection.commandline_contains must be an encoded-command flag (e.g. -enc)"
    if norm(rule.get("level")) not in {"high", "critical"}:
        return False, "level should be high or critical for this technique"
    return True, "Sigma rule for Office-spawns-encoded-PowerShell is well formed"


def check_scope(sub, results):
    prereqs = ["log_sources", "detections", "triage", "sigma"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-4 first"
    sc = sub.get("scope") or {}
    if sc.get("declare") not in (True, "true", "True"):
        return False, "set scope.declare = true to formally identify the incident"
    hosts = {norm_host(x) for x in (sc.get("compromised_hosts") or [])}
    if hosts != KEY_HOSTS:
        return False, "compromised_hosts is wrong — list only hosts where the attacker ran code or took data"
    if norm_host(sc.get("patient_zero")) != KEY_PATIENT_ZERO:
        return False, "patient_zero is wrong — which host was compromised first?"
    if norm(sc.get("c2_domain")) != KEY_C2_DOMAIN:
        return False, "c2_domain is wrong"
    if norm(sc.get("c2_ip")) != KEY_C2_IP:
        return False, "c2_ip is wrong"
    if norm_account(sc.get("lateral_movement_account")) != KEY_LATERAL_ACCOUNT:
        return False, "lateral_movement_account is wrong — which account authenticated to SRV-FILE01?"
    if norm_account(sc.get("initial_access_user")) != KEY_INITIAL_USER:
        return False, "initial_access_user is wrong — who opened the malicious document?"
    chain = {norm(k): norm_tech(v) for k, v in (sc.get("attack_chain") or {}).items()}
    for stage, accepted in KEY_CHAIN.items():
        if stage not in chain:
            return False, f"attack_chain missing stage: {stage}"
        if chain[stage] not in accepted:
            return False, f"attack_chain[{stage}] has the wrong ATT&CK technique id"
    return True, "incident scoped and identified: hosts, C2, account and ATT&CK chain all correct"


# ---------------------------------------------------------------------------
# Serving
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M06 detection & identification grader\n"
        "  GET  /goals             Exercise 1 worklist (detection goals)\n"
        "  GET  /alerts            SIEM alert queue to triage\n"
        "  GET  /logs/<name>       raw telemetry (sysmon.jsonl, windows_security.jsonl,\n"
        "                          dns.jsonl, network_conn.jsonl, auth.log)\n"
        "  POST /grade             validate submission.json -> flags\n",
        mimetype="text/plain",
    )


@app.get("/goals")
def goals():
    with open(os.path.join(DATA_DIR, "detection_goals.json")) as f:
        return Response(f.read(), mimetype="application/json")


@app.get("/alerts")
def alerts():
    with open(os.path.join(DATA_DIR, "alerts.jsonl")) as f:
        return Response(f.read(), mimetype="application/x-ndjson")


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
    results["log_sources"] = check_log_sources(sub)
    results["detections"] = check_detections(sub)
    results["triage"] = check_triage(sub)
    results["sigma"] = check_sigma(sub)
    results["scope"] = check_scope(sub, results)

    order = ["log_sources", "detections", "triage", "sigma", "scope"]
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

#!/usr/bin/env python3
"""
IR-200 Module 09 - Active Incident Containment
Deterministic containment-plan grader for Northwind case IR-2026-0462.

Serves the incident telemetry (escalation ticket, EDR detections, netflow, DNS,
auth events, host triage, asset inventory, action catalogue) and a /grade
endpoint that validates a submitted containment_plan.json and returns one flag
per passed check.

The grader is the stand-in for an incident commander's review: it rejects a plan
that mis-scopes the compromise, blocks the wrong (or the organisation's own)
indicators, selects an evidence-destroying or over-broad action, sequences the
steps so volatile evidence is lost, or fails to record the containment-strategy
trade-offs.

No external dependencies beyond Flask. Runs fully offline.
"""
import os
import re

from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/telemetry")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer keys (the incident facts, drawn from the telemetry artifacts)
# ---------------------------------------------------------------------------
KEY_HOSTS = {"WKSTN-14", "SRV-FILE-02"}          # confirmed compromised
KEY_ACCOUNTS = {"J.TAN", "SVC_BACKUP", "HELPDESK_ADM"}

# Hosts/accounts that look suspicious but are NOT compromised (traps).
FORBIDDEN_HOSTS = {"WKSTN-09", "SRV-DC-01", "SRV-PATCH-01", "JUMP-01",
                   "DNS-RESOLVER", "EDR-SIEM"}
FORBIDDEN_ACCOUNTS = {"A.PATEL", "R.OKORO"}

# IOCs the adversary owns (normalised lowercase). sha256 of the implant DLL.
KEY_IOCS = {
    "203.0.113.45",
    "telemetry-sync-cdn.net",
    "03336a52ed1007b28e4fd8823cc03b66e4f61643c8235d734aa06aca95066aa9",
}
# Observables that must NOT be blocked (own infra / victim host IPs / known good).
FORBIDDEN_IOCS = {
    "10.10.14.14", "10.10.20.12", "10.10.20.10", "10.10.14.9",
    "10.10.10.10", "10.10.50.20", "10.10.30.5", "10.10.30.9",
    "52.112.10.20",
    "outlook.office365.com", "windowsupdate.microsoft.com",
    "srv-file-02.northwind.local",
}

# Action codes.
REQUIRED_ACTIONS = {
    "ISOLATE_HOST", "CAPTURE_MEMORY", "BLOCK_C2_FW", "SINKHOLE_C2_DNS",
    "DISABLE_ACCOUNTS", "RESET_CREDENTIALS", "IMAGE_DISK", "PRESERVE_LOGS",
    "ENHANCE_MONITORING",
}
FORBIDDEN_ACTIONS = {
    "POWER_OFF_HOSTS", "REIMAGE_HOSTS", "DELETE_MALWARE",
    "REMOVE_PERSISTENCE", "BLOCK_ALL_EGRESS", "ISOLATE_ALL_HOSTS",
}
HOST_SCOPED = {"ISOLATE_HOST", "CAPTURE_MEMORY", "IMAGE_DISK"}

KEY_SHORT_TERM = {"ISOLATE_HOST", "BLOCK_C2_FW", "SINKHOLE_C2_DNS", "DISABLE_ACCOUNTS"}
KEY_LONG_TERM = {"RESET_CREDENTIALS", "ENHANCE_MONITORING"}

VALID_ISOLATION = {"network_isolation", "edr_host_isolation", "network_quarantine"}

FLAGS = {
    "scope": "FLAG{scope_confirmed}",
    "iocs": "FLAG{iocs_ready_to_block}",
    "containment_actions": "FLAG{containment_actions_selected}",
    "evidence_preservation": "FLAG{volatile_evidence_preserved}",
    "action_order": "FLAG{containment_sequenced}",
    "decision_record": "FLAG{containment_plan_approved}",
}
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def norm(v):
    return str(v).strip().lower() if v is not None else ""


def host_norm(v):
    return str(v).strip().upper() if v is not None else ""


def plan_codes(sub):
    """Ordered list of action codes from action_plan (steps sorted ascending)."""
    plan = sub.get("action_plan") or []
    rows = []
    for i, step in enumerate(plan):
        if not isinstance(step, dict):
            continue
        code = str(step.get("action") or "").strip().upper()
        try:
            n = int(step.get("step"))
        except (TypeError, ValueError):
            n = i + 1
        rows.append((n, i, code, step))
    rows.sort(key=lambda r: (r[0], r[1]))
    return [(c, s) for _, _, c, s in rows]


def targets_for(ordered, code):
    for c, step in ordered:
        if c == code:
            return {host_norm(t) for t in (step.get("targets") or [])}
    return None


# ---------------------------------------------------------------------------
# Checks - each returns (passed, detail)
# ---------------------------------------------------------------------------
def check_scope(sub):
    sc = sub.get("scope") or {}
    hosts = {host_norm(h) for h in (sc.get("compromised_hosts") or [])}
    accts = {host_norm(a) for a in (sc.get("compromised_accounts") or [])}
    if not hosts:
        return False, "scope.compromised_hosts is empty"
    bad_h = hosts & FORBIDDEN_HOSTS
    if bad_h:
        return False, ("these hosts are not confirmed compromised (clean / only monitored / own "
                       f"infra): {', '.join(sorted(bad_h))}")
    miss_h = KEY_HOSTS - hosts
    if miss_h:
        return False, f"missing compromised host(s): {', '.join(sorted(miss_h))}"
    extra_h = hosts - KEY_HOSTS
    if extra_h:
        return False, f"unknown host(s) in scope: {', '.join(sorted(extra_h))}"
    bad_a = accts & FORBIDDEN_ACCOUNTS
    if bad_a:
        return False, (f"these accounts are not compromised (approved admin / clean user): "
                       f"{', '.join(sorted(bad_a))}")
    miss_a = KEY_ACCOUNTS - accts
    if miss_a:
        return False, (f"missing compromised account(s) - every account whose creds were exposed "
                       f"or created by the adversary: {', '.join(sorted(miss_a))}")
    extra_a = accts - KEY_ACCOUNTS
    if extra_a:
        return False, f"unknown account(s) in scope: {', '.join(sorted(extra_a))}"
    return True, "scope correct: WKSTN-14 + SRV-FILE-02 and the three affected accounts"


def check_iocs(sub):
    iocs = sub.get("iocs_to_block") or []
    values = set()
    for i in iocs:
        v = norm(i.get("value")) if isinstance(i, dict) else norm(i)
        if v:
            values.add(v)
    if not values:
        return False, "iocs_to_block is empty"
    polluted = FORBIDDEN_IOCS & values
    if polluted:
        return False, (f"do not block your own infrastructure / victim hosts / known-good "
                       f"destinations: {', '.join(sorted(polluted))}")
    miss = KEY_IOCS - values
    if miss:
        return False, f"IOC block list missing {len(miss)} adversary indicator(s) (need C2 IP, C2 domain, implant sha256)"
    for v in values:
        if len(v) == 64 and not SHA_RE.match(v):
            return False, f"malformed sha256: {v}"
    return True, "IOC block list complete and clean: C2 IP, C2 domain and implant hash only"


def check_containment_actions(sub):
    ordered = plan_codes(sub)
    codes = [c for c, _ in ordered]
    codeset = set(codes)
    bad = codeset & FORBIDDEN_ACTIONS
    if bad:
        return False, (f"remove evidence-destroying / over-broad action(s) - not for the "
                       f"containment phase: {', '.join(sorted(bad))}")
    unknown = codeset - REQUIRED_ACTIONS - FORBIDDEN_ACTIONS
    if unknown:
        return False, f"unknown action code(s): {', '.join(sorted(unknown))}"
    miss = REQUIRED_ACTIONS - codeset
    if miss:
        return False, f"plan is missing required action(s): {', '.join(sorted(miss))}"
    for code in HOST_SCOPED:
        tgt = targets_for(ordered, code)
        if tgt != KEY_HOSTS:
            return False, (f"{code} must target exactly the compromised hosts "
                           f"({', '.join(sorted(KEY_HOSTS))}) - not the DC, clean hosts or 'all'")
    dis = targets_for(ordered, "DISABLE_ACCOUNTS")
    if dis is not None and dis and dis != KEY_ACCOUNTS:
        return False, "DISABLE_ACCOUNTS targets must be the three compromised accounts"
    return True, "all required containment/evidence actions selected, no traps, isolation scoped to the two compromised hosts"


def check_evidence_preservation(sub):
    ordered = plan_codes(sub)
    codes = [c for c, _ in ordered]
    codeset = set(codes)
    if codeset & FORBIDDEN_ACTIONS:
        return False, "a destructive action is present - volatile/disk evidence would be lost"
    for code in ("CAPTURE_MEMORY", "IMAGE_DISK"):
        if code not in codeset:
            return False, f"{code} is missing - evidence not preserved"
        if targets_for(ordered, code) != KEY_HOSTS:
            return False, f"{code} must cover both compromised hosts"
    if "PRESERVE_LOGS" not in codeset:
        return False, "PRESERVE_LOGS missing - perimeter/DNS/DC/EDR logs must be captured"
    dec = sub.get("decisions") or {}
    if dec.get("power_off") is not False:
        return False, "decisions.power_off must be false - powering off destroys the RAM evidence"
    if norm(dec.get("isolation_method")) not in VALID_ISOLATION:
        return False, "decisions.isolation_method must be a network-isolation method (keeps host live)"
    if codes.index("CAPTURE_MEMORY") > codes.index("IMAGE_DISK"):
        return False, "capture memory before imaging disk (order of volatility)"
    return True, "evidence preserved: memory + disk imaged on both hosts, logs retained, host isolated (not powered off)"


def check_action_order(sub):
    ordered = plan_codes(sub)
    codes = [c for c, _ in ordered]
    if set(codes) & FORBIDDEN_ACTIONS:
        return False, "remove the trap action(s) before the ordering can be scored"
    if REQUIRED_ACTIONS - set(codes):
        return False, "all required actions must be present before ordering is scored"
    if codes[0] != "ISOLATE_HOST":
        return False, "first action must be ISOLATE_HOST - stop the active C2/exfil at the least-destructive layer"
    idx = {c: codes.index(c) for c in set(codes)}
    if not (idx["ISOLATE_HOST"] < idx["CAPTURE_MEMORY"]):
        return False, "isolate the host, then capture memory (isolation keeps the host live so RAM is intact)"
    if not (idx["CAPTURE_MEMORY"] < idx["IMAGE_DISK"]):
        return False, "capture volatile memory before imaging disk (order of volatility)"
    if not (idx["DISABLE_ACCOUNTS"] < idx["RESET_CREDENTIALS"]):
        return False, "disable the compromised accounts first (short-term), then do the full credential reset (long-term)"
    return True, "sequence valid: isolate -> capture RAM -> block C2 -> kill identity -> image -> preserve -> durable fixes"


def check_decision_record(sub, results):
    prereqs = ["scope", "iocs", "containment_actions", "evidence_preservation", "action_order"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    cls = sub.get("classification") or {}
    st = {str(x).strip().upper() for x in (cls.get("short_term") or [])}
    lt = {str(x).strip().upper() for x in (cls.get("long_term") or [])}
    if st != KEY_SHORT_TERM:
        return False, ("classification.short_term must be exactly the immediate stop-the-bleeding "
                       "actions (isolate, block C2 fw, sinkhole DNS, disable accounts)")
    if lt != KEY_LONG_TERM:
        return False, ("classification.long_term must be the durable actions "
                       "(reset_credentials, enhance_monitoring)")
    dec = sub.get("decisions") or {}
    if dec.get("power_off") is not False:
        return False, "decisions.power_off must be false"
    if norm(dec.get("perimeter_block_scope")) != "c2_only":
        return False, "decisions.perimeter_block_scope must be 'c2_only' - blocking all egress is needless business disruption"
    if dec.get("eradication_deferred") is not True:
        return False, "decisions.eradication_deferred must be true - reimaging/malware removal is the Recovery phase, and acting now tips off the adversary"
    if len(str(dec.get("justification") or "").strip()) < 60:
        return False, "decisions.justification too thin (>= 60 chars: name the key trade-offs)"
    return True, "decision record complete: short/long-term split correct, trade-offs recorded - plan approved"


# ---------------------------------------------------------------------------
# Serving
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M09 active-containment grader\n"
        "  GET  /telemetry          list the incident telemetry artifacts\n"
        "  GET  /telemetry/<name>   read one artifact\n"
        "  POST /grade              validate containment_plan.json -> flags\n",
        mimetype="text/plain",
    )


@app.get("/telemetry")
def telemetry_list():
    try:
        names = sorted(f for f in os.listdir(DATA_DIR) if not f.startswith("."))
    except FileNotFoundError:
        names = []
    return jsonify({"artifacts": names})


@app.get("/telemetry/<name>")
def telemetry_get(name):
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
        "scope": check_scope(sub),
        "iocs": check_iocs(sub),
        "containment_actions": check_containment_actions(sub),
        "evidence_preservation": check_evidence_preservation(sub),
        "action_order": check_action_order(sub),
    }
    results["decision_record"] = check_decision_record(sub, results)

    order = ["scope", "iocs", "containment_actions",
             "evidence_preservation", "action_order", "decision_record"]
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

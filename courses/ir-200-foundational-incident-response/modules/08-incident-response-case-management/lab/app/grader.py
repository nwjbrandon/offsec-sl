#!/usr/bin/env python3
"""
IR-200 Module 08 — Incident Response Case Management
Deterministic case-record grader for Meridian Logistics case IR-2026-0417.

Serves the arriving intake artifacts (detection alert, triage notes, acquisition
log, IOC export, ops chat, intake form) and a /grade endpoint that validates a
submitted case.json and returns one flag per passed check.

The grader is the stand-in for a case platform's "validation on save": it rejects
a timeline that is not UTC-ordered, an evidence item without a matching hash, a
custody chain with a gap, an IOC list polluted with your own hosts, an ownerless
task, and metrics that don't match the recorded timestamps.

No external dependencies beyond Flask. Runs fully offline.
"""
import os
import re
from datetime import datetime, timezone

from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/intake")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer keys (the incident facts, drawn from the intake artifacts)
# ---------------------------------------------------------------------------
KEY_CASE_ID = "ir-2026-0417"
KEY_SEVERITY = "high"
VALID_SEVERITY = {"low", "medium", "high", "critical"}
VALID_CATEGORY = {"malware", "unauthorized_access", "data_breach", "dos", "policy_violation"}
KEY_CATEGORY = {"data_breach", "unauthorized_access"}   # exfil of data -> data breach (accept either)
KEY_HANDLER_SUBSTR = "santos"
VALID_STATUS = {"open", "investigating", "contained", "eradicated", "closed"}

# Four key timestamps (UTC). Stored as aware datetimes for instant-equality.
def _dt(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

KEY_FIRST = _dt("2026-12-09T14:02:00Z")
KEY_DETECTED = _dt("2026-12-10T08:15:00Z")
KEY_CONTAINED = _dt("2026-12-10T11:00:00Z")
KEY_RESOLVED = _dt("2026-12-11T15:00:00Z")

# Evidence integrity hashes (sha256), per evidence id.
KEY_SHA = {
    "E-001": "5408f90e0bacf052983e25eb7339e83396b7d1443a44ad8b63994cf15344c40b",
    "E-002": "accbbf48034c76488bc359e32dfd9ae77fd35aae45c2a7667802e78994e9ac3a",
    "E-003": "2836d0c90a6b229bead0a05023b0f56ba635748336134131b11397b0932689bc",
    "E-004": "620b65604deb2e21620ff4f08f3b01e161a91ccd3967be10f79e885020df3ea6",
}
REQUIRED_EVIDENCE = set(KEY_SHA)
ACQUIRE_ACTIONS = {"acquired", "collected", "imaged", "captured"}
VAULT = "evidence-vault"

# Required timeline milestones (instants that MUST appear).
REQUIRED_TIMES = {
    _dt("2026-12-09T14:02:00Z"),   # initial access (docm opened)
    _dt("2026-12-09T14:03:00Z"),   # C2 beacon
    _dt("2026-12-09T14:20:00Z"),   # LSASS dump
    _dt("2026-12-09T16:45:00Z"),   # lateral movement
    _dt("2026-12-09T22:30:00Z"),   # exfiltration
    _dt("2026-12-10T08:15:00Z"),   # detection / confirmed
    _dt("2026-12-10T11:00:00Z"),   # containment (WKSTN-07 isolated)
}

# IOCs the attacker owns (values, normalised lowercase).
REQUIRED_IOCS = {
    "cdn-sync-update.net",
    "198.51.100.23",
    "e81dd9c8b9e5f785d65f280858eea5ac21c67eee1cb9f585e26b390c7962d5ce",
    "90c56ff0fc567c01e6551f751da76c5b8240087ebf2bc7956eb910d6537f5f1a",
    "hkcu\\software\\microsoft\\windows\\currentversion\\run\\onedrivesync",
}
# Observables that are NOT indicators (our own infrastructure / authorised tool).
FORBIDDEN_IOCS = {"10.0.20.15", "10.0.5.9", "10.0.12.37"}

REQUIRED_TASKS = {"TSK-01", "TSK-02", "TSK-03", "TSK-04", "TSK-05", "TSK-06"}
VALID_TASK_STATUS = {"open", "in_progress", "blocked", "done"}

# Metrics (minutes). tolerance +/- 2 min for rounding.
KEY_MTTD = int((KEY_DETECTED - KEY_FIRST).total_seconds() // 60)        # 1093
KEY_TTC = int((KEY_CONTAINED - KEY_DETECTED).total_seconds() // 60)     # 165
KEY_MTTR = int((KEY_RESOLVED - KEY_DETECTED).total_seconds() // 60)     # 1845
TOL = 2

FLAGS = {
    "metadata": "FLAG{case_opened}",
    "evidence": "FLAG{chain_of_custody_intact}",
    "timeline": "FLAG{timeline_reconstructed}",
    "iocs": "FLAG{iocs_catalogued}",
    "tasks": "FLAG{tasks_assigned}",
    "handoff": "FLAG{case_handoff_ready}",
}
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def norm(v):
    return str(v).strip().lower() if v is not None else ""


def parse_dt(s):
    """Parse an ISO-8601 instant; return an aware datetime or None."""
    if not isinstance(s, str):
        return None
    t = s.strip()
    if not t:
        return None
    try:
        if t.endswith("Z"):
            t = t[:-1] + "+00:00"
        dt = datetime.fromisoformat(t)
        if dt.tzinfo is None:
            return None            # we require an explicit zone
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def is_utc_str(s):
    t = s.strip() if isinstance(s, str) else ""
    return t.endswith("Z") or t.endswith("+00:00")


def mins_ok(got, key):
    try:
        return abs(int(got) - key) <= TOL
    except (TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Checks — each returns (passed, detail)
# ---------------------------------------------------------------------------
def check_metadata(sub):
    m = sub.get("metadata") or {}
    if norm(m.get("case_id")) != KEY_CASE_ID:
        return False, "case_id is wrong — use the ID assigned in the ops channel (IR-<year>-<seq>)"
    if len(str(m.get("title") or "").strip()) < 5:
        return False, "title is missing or too short"
    sev = norm(m.get("severity"))
    if sev not in VALID_SEVERITY:
        return False, "severity must be one of low/medium/high/critical"
    if sev != KEY_SEVERITY:
        return False, "severity is wrong for ~2.3 GB of exfiltrated data"
    cat = norm(m.get("category"))
    if cat not in VALID_CATEGORY:
        return False, "category is not a recognised value"
    if cat not in KEY_CATEGORY:
        return False, "category is wrong — data was exfiltrated"
    if KEY_HANDLER_SUBSTR not in norm(m.get("handler")):
        return False, "handler is wrong — name the IR lead who opened the case"
    if norm(m.get("status")) not in VALID_STATUS:
        return False, "status must be a valid lifecycle value"
    pairs = [
        ("first_activity_at", KEY_FIRST),
        ("detected_at", KEY_DETECTED),
        ("contained_at", KEY_CONTAINED),
        ("resolved_at", KEY_RESOLVED),
    ]
    for field, key in pairs:
        raw = m.get(field)
        if not is_utc_str(raw):
            return False, f"{field} must be a UTC timestamp (trailing Z or +00:00)"
        dt = parse_dt(raw)
        if dt is None:
            return False, f"{field} is not a parseable ISO-8601 timestamp"
        if dt != key:
            return False, f"{field} does not match the evidenced instant"
    return True, "case opened: ID, severity, category, handler and the four key timestamps are correct"


def _check_one_custody(ev_id, item):
    sha = norm(item.get("sha256"))
    if not SHA_RE.match(sha):
        return f"{ev_id}: sha256 missing or not 64 hex chars"
    if sha != KEY_SHA[ev_id]:
        return f"{ev_id}: sha256 does not match the acquisition log (integrity not proven)"
    for field in ("source_host", "acquired_by", "method", "storage_location"):
        if not str(item.get(field) or "").strip():
            return f"{ev_id}: missing {field}"
    acq = parse_dt(item.get("acquired_at"))
    if acq is None or not is_utc_str(item.get("acquired_at")):
        return f"{ev_id}: acquired_at must be a UTC timestamp"
    custody = item.get("custody") or []
    if not isinstance(custody, list) or not custody:
        return f"{ev_id}: custody chain is empty"
    prev_time = None
    prev_to = None
    for i, c in enumerate(custody):
        at = parse_dt(c.get("at"))
        if at is None:
            return f"{ev_id}: custody entry {i+1} has no valid 'at' time"
        action = norm(c.get("action"))
        frm = norm(c.get("from"))
        to = norm(c.get("to"))
        if not action or not frm or not to:
            return f"{ev_id}: custody entry {i+1} is missing action/from/to"
        if i == 0:
            if action not in ACQUIRE_ACTIONS:
                return f"{ev_id}: custody must START with an acquisition (acquired/collected)"
            if at != acq:
                return f"{ev_id}: first custody time must equal acquired_at"
        else:
            if at <= prev_time:
                return f"{ev_id}: custody times must strictly increase (entry {i+1})"
            if frm != prev_to:
                return f"{ev_id}: custody gap at entry {i+1} — 'from' != previous 'to'"
        prev_time = at
        prev_to = to
    if prev_to != VAULT:
        return f"{ev_id}: chain must END with the item back at evidence-vault (current storage)"
    return None


def check_evidence(sub):
    items = sub.get("evidence") or []
    by_id = {}
    for it in items:
        eid = str(it.get("evidence_id") or "").strip().upper()
        if eid:
            by_id[eid] = it
    missing = REQUIRED_EVIDENCE - set(by_id)
    if missing:
        return False, f"missing evidence item(s): {', '.join(sorted(missing))}"
    for eid in sorted(REQUIRED_EVIDENCE):
        err = _check_one_custody(eid, by_id[eid])
        if err:
            return False, err
    return True, "evidence register complete: hashes match and all four custody chains are unbroken"


def check_timeline(sub):
    tl = sub.get("timeline") or []
    if not isinstance(tl, list) or len(tl) < len(REQUIRED_TIMES):
        return False, "timeline is empty or missing required milestones"
    times = []
    for i, e in enumerate(tl):
        if not is_utc_str(e.get("at")):
            return False, f"timeline entry {i+1} is not in UTC (needs trailing Z/+00:00)"
        dt = parse_dt(e.get("at"))
        if dt is None:
            return False, f"timeline entry {i+1} has an unparseable timestamp"
        if not str(e.get("event") or "").strip():
            return False, f"timeline entry {i+1} has no event description"
        if not str(e.get("evidence") or "").strip():
            return False, f"timeline entry {i+1} cites no evidence (a claim, not a finding)"
        if not str(e.get("actor") or "").strip():
            return False, f"timeline entry {i+1} has no actor"
        times.append(dt)
    if times != sorted(times):
        return False, "timeline is not in chronological order — sort entries ascending by time"
    have = set(times)
    miss = REQUIRED_TIMES - have
    if miss:
        pretty = ", ".join(d.strftime("%Y-%m-%dT%H:%M:%SZ") for d in sorted(miss))
        return False, f"timeline missing required milestone(s) at: {pretty}"
    return True, "timeline reconstructed: UTC, correctly ordered, every entry sourced, all milestones present"


def check_iocs(sub):
    iocs = sub.get("iocs") or []
    values = set()
    for i in iocs:
        v = norm(i.get("value"))
        if v:
            values.add(v)
    polluted = FORBIDDEN_IOCS & values
    if polluted:
        return False, (f"these are not indicators (own/victim/scanner), remove them: "
                       f"{', '.join(sorted(polluted))}")
    miss = REQUIRED_IOCS - values
    if miss:
        return False, f"IOC list missing {len(miss)} required indicator(s)"
    return True, "IOC list is complete and precise (attacker indicators only)"


def check_tasks(sub):
    tasks = sub.get("tasks") or []
    by_id = {}
    for t in tasks:
        tid = str(t.get("id") or "").strip().upper()
        if tid:
            by_id[tid] = t
    missing = REQUIRED_TASKS - set(by_id)
    if missing:
        return False, f"missing task(s): {', '.join(sorted(missing))}"
    for tid in sorted(REQUIRED_TASKS):
        t = by_id[tid]
        if not str(t.get("owner") or "").strip():
            return False, f"{tid} has no owner — every task needs an accountable owner"
        if norm(t.get("status")) not in VALID_TASK_STATUS:
            return False, f"{tid} has an invalid status (open/in_progress/blocked/done)"
    return True, "task board complete: all six tasks have an owner and a valid status"


def check_handoff(sub, results):
    prereqs = ["metadata", "evidence", "timeline", "iocs", "tasks"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    met = sub.get("metrics") or {}
    if not mins_ok(met.get("mttd_minutes"), KEY_MTTD):
        return False, f"metrics.mttd_minutes is wrong (detected - first_activity)"
    if not mins_ok(met.get("time_to_contain_minutes"), KEY_TTC):
        return False, f"metrics.time_to_contain_minutes is wrong (contained - detected)"
    if not mins_ok(met.get("mttr_minutes"), KEY_MTTR):
        return False, f"metrics.mttr_minutes is wrong (resolved - detected)"
    if norm((sub.get("metadata") or {}).get("status")) != "closed":
        return False, "at handoff the case status should be 'closed'"
    h = sub.get("handoff") or {}
    if not str(h.get("receiving_team") or "").strip():
        return False, "handoff.receiving_team is empty"
    if not str(h.get("current_status") or "").strip():
        return False, "handoff.current_status is empty"
    if len(str(h.get("summary") or "").strip()) < 80:
        return False, "handoff.summary is too thin (>= 80 chars — situation + outcome)"
    if not isinstance(h.get("outstanding_tasks"), list):
        return False, "handoff.outstanding_tasks must be a list (empty is fine if none)"
    if not str(h.get("next_steps") or "").strip():
        return False, "handoff.next_steps is empty"
    return True, "metrics correct and handoff is complete — case ready to transfer"


# ---------------------------------------------------------------------------
# Serving
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M08 case-management grader\n"
        "  GET  /intake            list the arriving incident artifacts\n"
        "  GET  /intake/<name>     read one artifact\n"
        "  POST /grade             validate case.json -> flags\n",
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
        "metadata": check_metadata(sub),
        "evidence": check_evidence(sub),
        "timeline": check_timeline(sub),
        "iocs": check_iocs(sub),
        "tasks": check_tasks(sub),
    }
    results["handoff"] = check_handoff(sub, results)

    order = ["metadata", "evidence", "timeline", "iocs", "tasks", "handoff"]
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

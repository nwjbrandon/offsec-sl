#!/usr/bin/env python3
"""
IR-200 Module 04 — Incident Response Communication Plans
Deterministic grader for the Meridian Pay (MERIDIAN-IR-2026-0419) scenario.

Serves the scenario artifacts and a /grade endpoint that validates a submission against the
answer key (stakeholder matrix, internal escalation timeline, regulatory notification clocks,
external audience scoping, good-vs-bad draft review, and the comms-plan activation) and returns
one flag per passed check.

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
# Exercise 1 — stakeholder matrix: category (internal/external) + owning role
KEY_CATEGORY = {
    "st-1": "internal",   # Board of Directors
    "st-2": "internal",   # All employees
    "st-3": "internal",   # SOC / internal responders
    "st-4": "external",   # Customers
    "st-5": "external",   # News media
    "st-6": "external",   # EU DPA
    "st-7": "external",   # SEC
    "st-8": "external",   # Card brands via acquirer
    "st-9": "external",   # Law enforcement (FBI)
    "st-10": "external",  # Cyber insurer
}
KEY_OWNER = {
    "st-1": "ciso",             # governance briefing to the board
    "st-2": "comms_lead",       # internal workforce update
    "st-3": "incident_manager", # operational coordination
    "st-4": "comms_lead",       # customers (business message)
    "st-5": "comms_lead",       # media (single spokesperson)
    "st-6": "legal_counsel",    # regulator
    "st-7": "legal_counsel",    # securities regulator
    "st-8": "legal_counsel",    # card brands (contractual)
    "st-9": "legal_counsel",    # law enforcement
    "st-10": "legal_counsel",   # insurer (contractual)
}
VALID_CATEGORY = {"internal", "external"}
VALID_OWNER = {"incident_manager", "ciso", "legal_counsel", "comms_lead", "executive_sponsor"}

# Exercise 2 — internal escalation timeline (SEV-1)
KEY_SEVERITY = "sev-1"
KEY_EXEC_MIN = 60
KEY_LEGAL_MIN = 60
KEY_BOARD_REQUIRED = True

# Exercise 3 — regulatory clocks: required + deadline token
KEY_REG = {
    "gdpr": {"required": True, "deadline": "72h"},
    "sec_8k": {"required": True, "deadline": "4_business_days"},
    "pci_dss": {"required": True, "deadline": "immediately"},
    "state_breach": {"required": True, "deadline": "without_undue_delay"},
    "hipaa": {"required": False, "deadline": "not_applicable"},
}
VALID_DEADLINE = {
    "immediately", "72h", "4_business_days",
    "without_undue_delay", "60_days", "not_applicable",
}

# Exercise 4 — external audience scoping: notify + legal_approval_required
KEY_AUD = {
    "aud-1": {"notify": True, "legal_approval_required": True},   # affected customers
    "aud-2": {"notify": False, "legal_approval_required": False}, # NOT affected -> do not notify
    "aud-3": {"notify": True, "legal_approval_required": True},   # media
    "aud-4": {"notify": True, "legal_approval_required": True},   # regulator
    "aud-5": {"notify": True, "legal_approval_required": False},  # internal staff
}

# Exercise 5 — draft review: acceptable/not_acceptable + the approved holding statement
KEY_DRAFTS = {
    "d1": "not_acceptable",  # speculation/attribution + premature all-clear
    "d2": "not_acceptable",  # premature all-clear
    "d3": "acceptable",      # good holding statement
    "d4": "not_acceptable",  # breaks single-voice, leaks detail
    "d5": "not_acceptable",  # blames an individual
    "d6": "acceptable",      # good scoped notification (post-forensics)
    "d7": "not_acceptable",  # absolute guarantees
}
KEY_HOLDING = "d3"
VALID_VERDICT = {"acceptable", "not_acceptable"}

# Exercise 6 — activation (capstone)
KEY_ACTIVATE = True
KEY_SPOKESPERSON = "comms_lead"
KEY_APPROVAL_CHAIN = "legal_and_exec"
KEY_TIGHTEST_HOURS = 72
VALID_APPROVAL_CHAIN = {"none", "incident_manager", "legal_counsel", "legal_and_exec"}

FLAGS = {
    "stakeholder_matrix": "FLAG{stakeholders_mapped}",
    "escalation": "FLAG{escalation_path_set}",
    "regulatory": "FLAG{notification_clocks_identified}",
    "notification_matrix": "FLAG{audiences_scoped}",
    "draft_review": "FLAG{good_from_bad_comms}",
    "activation": "FLAG{comms_plan_activated}",
}


def norm(v):
    # Lowercase/trim, fold spaces to underscores. Hyphens kept so ids like
    # "st-1"/"aud-1"/"d3" survive; values use underscores.
    return str(v).strip().lower().replace(" ", "_") if v is not None else ""


def as_bool(v):
    if isinstance(v, bool):
        return v
    return norm(v) in ("true", "yes", "1")


# ---------------------------------------------------------------------------
# Checks — each returns (passed: bool, detail: str)
# ---------------------------------------------------------------------------
def check_stakeholder_matrix(sub):
    sm = sub.get("stakeholder_matrix") or {}
    cats = {norm(k): norm((v or {}).get("category")) for k, v in sm.items()}
    owners = {norm(k): norm((v or {}).get("owner")) for k, v in sm.items()}

    missing = [k for k in KEY_CATEGORY if k not in sm]
    if missing:
        return False, f"missing matrix rows for: {', '.join(sorted(missing))}"
    bad = [v for v in cats.values() if v not in VALID_CATEGORY]
    if bad:
        return False, f"invalid category value(s): {', '.join(sorted(set(bad)))}"
    bad = [v for v in owners.values() if v not in VALID_OWNER]
    if bad:
        return False, f"invalid owner role(s): {', '.join(sorted(set(bad)))}"
    wrong_cat = [k for k, v in KEY_CATEGORY.items() if cats.get(k) != v]
    if wrong_cat:
        return False, f"{len(wrong_cat)} stakeholder(s) classified internal/external wrongly"
    wrong_owner = [k for k, v in KEY_OWNER.items() if owners.get(k) != v]
    if wrong_owner:
        return False, f"{len(wrong_owner)} stakeholder(s) assigned the wrong owning role"
    return True, "all ten stakeholders classified and assigned the correct single owner"


def check_escalation(sub):
    esc = sub.get("escalation") or {}
    if norm(esc.get("severity")) != KEY_SEVERITY:
        return False, "severity is wrong — confirmed sensitive-data breach + core outage at a public/regulated firm"
    try:
        exec_min = int(esc.get("notify_executives_within_minutes"))
        legal_min = int(esc.get("notify_legal_within_minutes"))
    except (TypeError, ValueError):
        return False, "notify_executives_within_minutes and notify_legal_within_minutes must be numbers"
    if exec_min != KEY_EXEC_MIN:
        return False, "notify_executives_within_minutes is wrong — read the SEV-1 SLA from the escalation policy"
    if legal_min != KEY_LEGAL_MIN:
        return False, "notify_legal_within_minutes is wrong — read the SEV-1 SLA from the escalation policy"
    if as_bool(esc.get("board_notification_required")) != KEY_BOARD_REQUIRED:
        return False, "board_notification_required is wrong — a material SEV-1 is a governance matter"
    return True, "incident classified SEV-1 with correct executive/legal SLAs and board notification"


def check_regulatory(sub):
    reg = sub.get("regulatory") or {}
    missing = [k for k in KEY_REG if k not in reg]
    if missing:
        return False, f"missing regime(s): {', '.join(sorted(missing))}"
    for k in KEY_REG:
        entry = reg.get(k) or {}
        dl = norm(entry.get("deadline"))
        if dl not in VALID_DEADLINE:
            return False, f"invalid deadline token for {k}: use one from valid_deadline_tokens"
    wrong_req = [k for k, v in KEY_REG.items()
                 if as_bool((reg.get(k) or {}).get("required")) != v["required"]]
    if wrong_req:
        return False, f"'required' is wrong for: {', '.join(sorted(wrong_req))} (does the regime actually apply?)"
    wrong_dl = [k for k, v in KEY_REG.items()
                if norm((reg.get(k) or {}).get("deadline")) != v["deadline"]]
    if wrong_dl:
        return False, f"deadline is wrong for: {', '.join(sorted(wrong_dl))}"
    return True, "all five regimes evaluated; GDPR 72h / SEC 4 business days / PCI immediate / state / HIPAA N/A"


def check_notification_matrix(sub):
    nm = sub.get("notification_matrix") or {}
    missing = [k for k in KEY_AUD if k not in nm]
    if missing:
        return False, f"missing audience decision(s) for: {', '.join(sorted(missing))}"
    wrong_notify = [k for k, v in KEY_AUD.items()
                    if as_bool((nm.get(k) or {}).get("notify")) != v["notify"]]
    if wrong_notify:
        return False, f"notify decision wrong for: {', '.join(sorted(wrong_notify))} (over- or under-notifying?)"
    wrong_appr = [k for k, v in KEY_AUD.items()
                  if as_bool((nm.get(k) or {}).get("legal_approval_required")) != v["legal_approval_required"]]
    if wrong_appr:
        return False, f"legal_approval_required wrong for: {', '.join(sorted(wrong_appr))}"
    return True, "all five audiences scoped correctly, including not notifying the unaffected"


def check_draft_review(sub):
    dr = sub.get("draft_review") or {}
    verdicts = {norm(k): norm(v) for k, v in (dr.get("verdicts") or {}).items()}
    missing = [k for k in KEY_DRAFTS if k not in verdicts]
    if missing:
        return False, f"missing verdict for: {', '.join(sorted(missing))}"
    bad = [k for k, v in verdicts.items() if v not in VALID_VERDICT]
    if bad:
        return False, f"invalid verdict value for: {', '.join(sorted(bad))} (use acceptable|not_acceptable)"
    wrong = [k for k, v in KEY_DRAFTS.items() if verdicts.get(k) != v]
    if wrong:
        return False, f"{len(wrong)} draft(s) judged wrongly against the good/bad-comms principles"
    if norm(dr.get("approved_holding_statement")) != KEY_HOLDING:
        return False, "approved_holding_statement is wrong — pick the one correct Day-0 holding statement"
    return True, "all seven drafts judged correctly and the holding statement identified"


def check_activation(sub, results):
    prereqs = ["stakeholder_matrix", "escalation", "regulatory", "notification_matrix", "draft_review"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    act = sub.get("activation") or {}
    if as_bool(act.get("activate")) != KEY_ACTIVATE:
        return False, "set activation.activate = true to activate the communication plan"
    if norm(act.get("single_spokesperson")) != KEY_SPOKESPERSON:
        return False, "single_spokesperson is wrong — one voice owns all external statements"
    if norm(act.get("external_approval_chain")) not in VALID_APPROVAL_CHAIN:
        return False, "external_approval_chain must be one of: none|incident_manager|legal_counsel|legal_and_exec"
    if norm(act.get("external_approval_chain")) != KEY_APPROVAL_CHAIN:
        return False, "external_approval_chain is wrong — external statements need both legal and executive sign-off"
    try:
        hours = int(act.get("tightest_statutory_deadline_hours"))
    except (TypeError, ValueError):
        return False, "tightest_statutory_deadline_hours must be a number"
    if hours != KEY_TIGHTEST_HOURS:
        return False, "tightest_statutory_deadline_hours is wrong — which regime has the tightest fixed-hour clock?"
    if norm(act.get("holding_statement")) != KEY_HOLDING:
        return False, "holding_statement must be the approved Day-0 statement from check 5"
    return True, "communication plan activated: spokesperson, approval chain, 72h clock and holding statement set"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M04 grader — Meridian Pay (MERIDIAN-IR-2026-0419)\n"
        "  GET  /brief           the incident brief (markdown)\n"
        "  GET  /stakeholders    stakeholder roster to classify and assign (csv)\n"
        "  GET  /escalation      internal escalation policy + severity rubric\n"
        "  GET  /regulators      regulatory/contractual regimes to evaluate\n"
        "  GET  /audiences       external audiences to scope\n"
        "  GET  /drafts          candidate statements to judge good/bad\n"
        "  GET  /template        holding-statement template\n"
        "  POST /grade           validate submission.json -> flags\n",
        mimetype="text/plain",
    )


def _serve(fname, mime):
    path = os.path.join(DATA_DIR, fname)
    if not os.path.isfile(path):
        return Response("not found\n", status=404, mimetype="text/plain")
    with open(path) as f:
        return Response(f.read(), mimetype=mime)


@app.get("/brief")
def brief():
    return _serve("incident_brief.md", "text/markdown")


@app.get("/stakeholders")
def stakeholders():
    return _serve("stakeholders.csv", "text/csv")


@app.get("/escalation")
def escalation():
    return _serve("escalation_policy.json", "application/json")


@app.get("/regulators")
def regulators():
    return _serve("regulators.json", "application/json")


@app.get("/audiences")
def audiences():
    return _serve("audiences.json", "application/json")


@app.get("/drafts")
def drafts():
    return _serve("drafts.json", "application/json")


@app.get("/template")
def template():
    return _serve("templates/holding_statement_template.md", "text/markdown")


@app.post("/grade")
def grade():
    try:
        sub = request.get_json(force=True) or {}
    except Exception:
        return jsonify({"error": "body must be valid JSON"}), 400

    results = {}
    results["stakeholder_matrix"] = check_stakeholder_matrix(sub)
    results["escalation"] = check_escalation(sub)
    results["regulatory"] = check_regulatory(sub)
    results["notification_matrix"] = check_notification_matrix(sub)
    results["draft_review"] = check_draft_review(sub)
    results["activation"] = check_activation(sub, results)

    order = ["stakeholder_matrix", "escalation", "regulatory",
             "notification_matrix", "draft_review", "activation"]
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

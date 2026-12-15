#!/usr/bin/env python3
"""
IR-200 Module 11 - Initial Impact Assessment
Deterministic impact-assessment grader for Lumina Diagnostics case LD-2026-0098.

Serves the incident telemetry (intake brief, detection timeline, asset and data
inventories, access evidence, data-flow notes, the severity rubric and the
notification matrix) and a /grade endpoint that validates a submitted
impact_assessment.json and returns one flag per passed check.

The grader is the stand-in for the incident commander + privacy/legal review that
signs off an initial impact assessment. It rejects an assessment that over- or
under-scopes the affected systems and data, misclassifies the exposed data,
mis-rates the CIA impact, computes the wrong severity band, triggers the wrong
set of regulatory/contractual notifications, or escalates without a recorded
rationale.

Scoring model (from telemetry/06_severity_rubric.md), fully deterministic:
    severity_score = 2*max(C, I, A) + 1.5*data_sensitivity + 1.5*scope_factor
    bands:  0-5 Low | 6-10 Medium | 11-15 High | 16-20 Critical

No external dependencies beyond Flask. Runs fully offline.
"""
import os

from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/telemetry")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer keys (the incident facts, drawn from the telemetry artifacts)
# ---------------------------------------------------------------------------
# Systems the attacker actually reached (any access), per 04_access_evidence.csv.
KEY_ACCESSED = {"APP-WEB-01", "DB-PATIENTS-01", "DB-ANALYTICS-01"}
# Of those, the store where sensitive regulated data was confirmed exposed/exfiltrated.
KEY_EXPOSED_STORES = {"DB-PATIENTS-01"}

# Systems that look involved but were NOT accessed (traps):
#   DB-BILLING-01 / PCI-VAULT  - connection blocked by segmentation ACL (no access)
#   FS-HR-01                   - EDR probe/scan only, no authenticated access
#   BKP-01, DB-DC-01           - unrelated noise / not touched
FORBIDDEN_ACCESSED = {"DB-BILLING-01", "PCI-VAULT", "FS-HR-01", "BKP-01", "DB-DC-01"}
FORBIDDEN_EXPOSED = {"DB-BILLING-01", "PCI-VAULT", "FS-HR-01", "DB-ANALYTICS-01",
                     "BKP-01", "DB-DC-01"}

KEY_RECORDS = 42000          # confirmed patient records exfiltrated
RECORD_TOL = 1500
KEY_EU = 6500                # EU data subjects within that set
EU_TOL = 750

# Data classifications CONFIRMED exposed. Patient records carry PHI + regulated PII.
KEY_CLASSES = {"PHI", "PII"}
# De-identified analytics data and the un-reached billing/HR stores are NOT exposure.
FORBIDDEN_CLASSES = {"CHD", "EMPLOYEE_PII", "DEIDENTIFIED"}
VALID_CLASSES = {"PHI", "PII", "CHD", "EMPLOYEE_PII", "DEIDENTIFIED", "INTERNAL", "PUBLIC"}

KEY_FRAMEWORKS = {"HIPAA", "GDPR", "US_STATE_BREACH"}
FORBIDDEN_FRAMEWORKS = {"PCI_DSS"}
VALID_FRAMEWORKS = {"HIPAA", "GDPR", "US_STATE_BREACH", "PCI_DSS"}

# CIA: confidentiality is anchored (massive confirmed sensitive exposure); integrity
# and availability have a defensible range given the read-only evidence + the
# missing-log window.
KEY_C = 4
KEY_I_RANGE = {1, 2}
KEY_A_RANGE = {0, 1}

KEY_SENS = 4                 # data_sensitivity: highest class exposed is special-category PHI
KEY_SCOPE = 4               # scope_factor: > 10,000 affected records
KEY_SCORE = 20              # 2*4 + 1.5*4 + 1.5*4
SCORE_TOL = 2
KEY_BAND = "critical"

KEY_TRIGGERS = {
    "hipaa_breach_notification": True,   # PHI of identifiable individuals breached
    "hipaa_media_notice": True,          # > 500 residents in a jurisdiction
    "gdpr_art33_authority": True,        # EU data subjects -> notify SA within 72h
    "gdpr_art34_data_subjects": True,    # special-category data -> high risk -> notify subjects
    "us_state_breach_law": True,         # US residents' personal information
    "pci_card_brand": False,             # cardholder data store never accessed
    "contractual_customer_notice": True, # processor/BA notice to covered-entity customers
}

REQUIRED_NOTIFY = {"executive", "legal", "privacy_officer"}
VALID_NOTIFY = {"executive", "legal", "privacy_officer", "affected_individuals",
                "affected_customers", "regulators", "law_enforcement", "soc"}

FLAGS = {
    "scope": "FLAG{scope_assessed}",
    "data_exposure": "FLAG{data_classified}",
    "cia_impact": "FLAG{cia_rated}",
    "severity": "FLAG{severity_scored}",
    "notifications": "FLAG{obligations_identified}",
    "assessment": "FLAG{impact_assessment_complete}",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def host_norm(v):
    return str(v).strip().upper() if v is not None else ""


def tok_norm(v):
    return str(v).strip().upper() if v is not None else ""


def to_int(v):
    try:
        return int(float(str(v).replace(",", "").strip()))
    except (TypeError, ValueError):
        return None


def band_from_score(score):
    if score is None:
        return None
    if score <= 5:
        return "low"
    if score <= 10:
        return "medium"
    if score <= 15:
        return "high"
    return "critical"


# ---------------------------------------------------------------------------
# Checks - each returns (passed, detail)
# ---------------------------------------------------------------------------
def check_scope(sub):
    sc = sub.get("scope") or {}
    accessed = {host_norm(h) for h in (sc.get("accessed_systems") or [])}
    exposed = {host_norm(h) for h in (sc.get("compromised_data_stores") or [])}

    if not accessed:
        return False, "scope.accessed_systems is empty"
    bad = accessed & FORBIDDEN_ACCESSED
    if bad:
        return False, (f"these systems were not accessed (connection blocked / probe only / "
                       f"untouched): {', '.join(sorted(bad))}")
    miss = KEY_ACCESSED - accessed
    if miss:
        return False, f"missing accessed system(s): {', '.join(sorted(miss))}"
    extra = accessed - KEY_ACCESSED
    if extra:
        return False, f"unknown system(s) in accessed_systems: {', '.join(sorted(extra))}"

    if not exposed:
        return False, "scope.compromised_data_stores is empty"
    bad_e = exposed & FORBIDDEN_EXPOSED
    if bad_e:
        return False, (f"no sensitive regulated data was confirmed exposed from these "
                       f"(de-identified / un-reached): {', '.join(sorted(bad_e))}")
    if exposed != KEY_EXPOSED_STORES:
        return False, ("compromised_data_stores must be exactly the store with confirmed "
                       "sensitive-data exposure (DB-PATIENTS-01)")

    rec = to_int(sc.get("affected_record_count"))
    if rec is None or abs(rec - KEY_RECORDS) > RECORD_TOL:
        return False, (f"affected_record_count must be the confirmed exfiltrated patient-record "
                       f"count (~{KEY_RECORDS}, +/-{RECORD_TOL})")
    eu = to_int(sc.get("eu_data_subjects_affected"))
    if eu is None or abs(eu - KEY_EU) > EU_TOL:
        return False, (f"eu_data_subjects_affected must be the EU subset (~{KEY_EU}, "
                       f"+/-{EU_TOL})")
    return True, ("scope correct: 3 systems accessed, 1 store (DB-PATIENTS-01) with confirmed "
                  "exposure, ~42,000 records incl. ~6,500 EU subjects")


def check_data_exposure(sub):
    de = sub.get("data_exposure") or {}
    classes = {tok_norm(c) for c in (de.get("classifications_exposed") or [])}
    frameworks = {tok_norm(f) for f in (de.get("frameworks_in_scope") or [])}

    if not classes:
        return False, "data_exposure.classifications_exposed is empty"
    unknown_c = classes - VALID_CLASSES
    if unknown_c:
        return False, f"unknown classification token(s): {', '.join(sorted(unknown_c))}"
    bad_c = classes & FORBIDDEN_CLASSES
    if bad_c:
        return False, (f"these classes were not exposed (de-identified, or in an un-reached "
                       f"store): {', '.join(sorted(bad_c))}")
    if classes != KEY_CLASSES:
        return False, "classifications_exposed must be exactly {PHI, PII} (the patient records)"

    if not frameworks:
        return False, "data_exposure.frameworks_in_scope is empty"
    unknown_f = frameworks - VALID_FRAMEWORKS
    if unknown_f:
        return False, f"unknown framework token(s): {', '.join(sorted(unknown_f))}"
    bad_f = frameworks & FORBIDDEN_FRAMEWORKS
    if bad_f:
        return False, ("PCI_DSS is not in scope: no cardholder-data store was accessed "
                       "(billing DB connection was blocked; the PAN vault was never reached)")
    if frameworks != KEY_FRAMEWORKS:
        return False, "frameworks_in_scope must be exactly {HIPAA, GDPR, US_STATE_BREACH}"
    return True, "data classified: PHI+PII exposed; HIPAA, GDPR and US state breach law in scope; PCI not"


def check_cia(sub):
    cia = sub.get("cia_impact") or {}
    c = to_int(cia.get("confidentiality"))
    i = to_int(cia.get("integrity"))
    a = to_int(cia.get("availability"))
    if c is None or i is None or a is None:
        return False, "cia_impact needs integer confidentiality, integrity and availability (0-4)"
    if c != KEY_C:
        return False, ("confidentiality must be 4 (Severe): a large volume of special-category "
                       "data was confirmed exfiltrated")
    if i not in KEY_I_RANGE:
        return False, ("integrity should be Low (1-2): access was read-only with no evidence of "
                       "modification, but a missing-log window leaves residual uncertainty - not 0, not High")
    if a not in KEY_A_RANGE:
        return False, "availability should be None/Low (0-1): services stayed up, no outage"
    return True, f"CIA rated C={c} (Severe), I={i} (Low), A={a} (None/Low)"


def check_severity(sub):
    cia = sub.get("cia_impact") or {}
    c = to_int(cia.get("confidentiality"))
    i = to_int(cia.get("integrity"))
    a = to_int(cia.get("availability"))
    sens = to_int(sub.get("data_sensitivity"))
    scope = to_int(sub.get("scope_factor"))
    sev = sub.get("severity") or {}
    score = to_int(sev.get("score"))
    band = str(sev.get("band") or "").strip().lower()

    if sens != KEY_SENS:
        return False, ("data_sensitivity must be 4: the highest class exposed is special-category "
                       "PHI")
    if scope != KEY_SCOPE:
        return False, "scope_factor must be 4: more than 10,000 records are affected"
    if None in (c, i, a):
        return False, "cia_impact must be filled in before severity can be scored"
    expected = 2 * max(c, i, a) + 1.5 * sens + 1.5 * scope
    if score is None:
        return False, "severity.score missing"
    if abs(score - KEY_SCORE) > SCORE_TOL:
        return False, (f"severity.score should be ~{KEY_SCORE} "
                       f"(2*max(C,I,A) + 1.5*sensitivity + 1.5*scope = {expected:g})")
    if band != KEY_BAND:
        return False, (f"severity.band must be 'Critical' (score {KEY_SCORE} is in the 16-20 band)")
    if band_from_score(score) != KEY_BAND:
        return False, "severity.score and band are inconsistent with the rubric"
    return True, f"severity scored: {KEY_SCORE}/20 -> Critical (Sev-1)"


def check_notifications(sub):
    nt = sub.get("notification_triggers") or {}
    for key, want in KEY_TRIGGERS.items():
        if key not in nt:
            return False, f"notification_triggers.{key} missing"
        if bool(nt.get(key)) is not want:
            if want:
                return False, f"notification_triggers.{key} should be true for this incident"
            return False, (f"notification_triggers.{key} should be false - "
                           "no cardholder data store was accessed, so PCI/card-brand notice is not triggered")
    return True, ("obligations correct: HIPAA (incl. media), GDPR Art.33 + Art.34, US state law, "
                  "contractual customer notice; PCI not triggered")


def check_assessment(sub, results):
    prereqs = ["scope", "data_exposure", "cia_impact", "severity", "notifications"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    esc = sub.get("escalation") or {}
    if esc.get("declare_major_incident") is not True:
        return False, ("escalation.declare_major_incident must be true - a Critical confirmed "
                       "PHI/GDPR breach is a major incident")
    if str(esc.get("severity_band") or "").strip().lower() != KEY_BAND:
        return False, "escalation.severity_band must match the assessed band (Critical)"
    notify = {tok_norm(n).lower() for n in (esc.get("notify") or [])}
    unknown_n = notify - VALID_NOTIFY
    if unknown_n:
        return False, f"unknown notify target(s): {', '.join(sorted(unknown_n))}"
    miss_n = REQUIRED_NOTIFY - notify
    if miss_n:
        return False, (f"escalation.notify must include the key internal stakeholders "
                       f"(missing: {', '.join(sorted(miss_n))})")
    clk = esc.get("regulatory_clock") or {}
    if clk.get("gdpr_72h_started") is not True:
        return False, ("escalation.regulatory_clock.gdpr_72h_started must be true - the 72-hour "
                       "GDPR Art.33 clock runs from awareness")
    just = str(esc.get("justification") or "").strip()
    if len(just) < 80:
        return False, ("escalation.justification too thin (>= 80 chars: name the severity driver, "
                       "the confirmed-vs-suspected scope, and how you handled the missing-log uncertainty)")
    return True, "assessment complete: major incident declared, stakeholders + regulators engaged, rationale recorded"


# ---------------------------------------------------------------------------
# Serving
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M11 initial-impact-assessment grader\n"
        "  GET  /telemetry          list the incident telemetry artifacts\n"
        "  GET  /telemetry/<name>   read one artifact\n"
        "  POST /grade              validate impact_assessment.json -> flags\n",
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
        "data_exposure": check_data_exposure(sub),
        "cia_impact": check_cia(sub),
        "severity": check_severity(sub),
        "notifications": check_notifications(sub),
    }
    results["assessment"] = check_assessment(sub, results)

    order = ["scope", "data_exposure", "cia_impact", "severity",
             "notifications", "assessment"]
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

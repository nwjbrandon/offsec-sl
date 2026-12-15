#!/usr/bin/env python3
"""
IR-200 Module 10 — Incident Eradication and Recovery
Deterministic grader for the eradication & recovery plan of case IR-2026-0455 (WEB01).

Serves the contained host's state telemetry (process list, sockets, cron, systemd,
accounts, SSH keys, SUID/loader, web root, patch state, artifact hashes, catalog) and
a /grade endpoint that validates a submitted remediation_plan.json and returns one
flag per passed check.

The grader is the stand-in for the reviewer / change-advisory gate that will not lift
containment until: every foothold is enumerated (and no benign look-alike is flagged),
the root cause is identified, each foothold is mapped to a correct eradication action,
the recovery phases are correctly sequenced, each mechanism has a validation check, and
the capstone (rebuild decision + exit criteria + recurrence monitoring) is complete.

No external dependencies beyond Flask. Runs fully offline.
"""
import os

from flask import Flask, request, jsonify, Response

DATA_DIR = os.environ.get("DATA_DIR", "/intake")
app = Flask(__name__)

# ---------------------------------------------------------------------------
# Answer keys (the host facts, drawn from the intake telemetry)
# ---------------------------------------------------------------------------
# The eight footholds / persistence mechanisms that MUST be found. Each is matched by
# a predicate over the submitted `locator` so a learner can write the path or the name.
REQUIRED_KEYS = [
    "webshell", "cron", "systemd_service", "systemd_timer",
    "account", "ssh_key", "suid_backdoor", "loader_rootkit",
]

VALID_TYPES = {
    "webshell", "cron", "systemd_service", "systemd_timer",
    "account", "ssh_key", "suid_backdoor", "loader_rootkit",
}

# Actions acceptable for each foothold (plus the two universal "rebuild" actions).
SPECIFIC_ACTIONS = {
    "webshell": {"delete_file"},
    "cron": {"delete_file"},
    "systemd_service": {"remove_unit"},
    "systemd_timer": {"remove_unit"},
    "account": {"delete_account"},
    "ssh_key": {"remove_ssh_key"},
    "suid_backdoor": {"delete_file"},
    "loader_rootkit": {"delete_file"},
}
UNIVERSAL_ACTIONS = {"rebuild_host", "restore_from_backup"}
VALID_ACTIONS = (
    {"delete_file", "remove_unit", "delete_account", "remove_ssh_key",
     "patch_software", "rotate_credential"} | UNIVERSAL_ACTIONS
)

# Recovery phases and the ordering constraints the reviewer enforces.
REQUIRED_PHASES = {
    "preserve_evidence", "eradicate_footholds", "remediate_root_cause",
    "rotate_credentials", "validate_eradication", "enhanced_monitoring",
    "restore_connectivity", "close_incident",
}
ORDER_RULES = [
    # (A must come before B, human-readable reason)
    ("preserve_evidence", "eradicate_footholds", "preserve evidence before destroying it"),
    ("preserve_evidence", "remediate_root_cause", "preserve evidence before you start changing the host"),
    ("eradicate_footholds", "validate_eradication", "eradicate before you can validate removal"),
    ("remediate_root_cause", "restore_connectivity", "patch the root cause before returning to production"),
    ("rotate_credentials", "restore_connectivity", "rotate burned credentials before restoring"),
    ("validate_eradication", "restore_connectivity", "validate clean state before lifting containment"),
    ("enhanced_monitoring", "restore_connectivity", "monitoring must be live before the host is exposed"),
    ("restore_connectivity", "close_incident", "restore before you close the incident"),
]

# Root cause.
KEY_CVE = "CVE-2026-48155"
KEY_FIXED_VERSION = "2.3.4"

FLAGS = {
    "footholds": "FLAG{footholds_enumerated}",
    "root_cause": "FLAG{root_cause_found}",
    "eradication": "FLAG{footholds_eradicated}",
    "recovery": "FLAG{recovery_sequenced}",
    "validation": "FLAG{eradication_validated}",
    "capstone": "FLAG{recovery_complete}",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def norm(v):
    return str(v).strip().lower() if v is not None else ""


def required_key_for(loc):
    """Map a normalised locator to the required foothold it identifies, or None."""
    l = loc
    if "thumb.php" in l:
        return "webshell"
    if "certbot-renew" in l:
        return "cron"
    if "netcheck.service" in l:
        return "systemd_service"
    if "netcheck.timer" in l:
        return "systemd_timer"
    if "ftpadmin" in l:
        return "account"
    if "/root/.ssh" in l or ("authorized_keys" in l and "root" in l):
        return "ssh_key"
    if ".sysd" in l:
        return "suid_backdoor"
    if "ld.so.preload" in l:
        return "loader_rootkit"
    return None


_BENIGN_TOKENS = [
    "logrotate", "apache2.service", "ssh.service", "sshd.service",
    "mariadb.service", "cron.service", "e2scrub", "apt-daily",
    "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/chsh", "/usr/bin/chfn",
    "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/mount", "/usr/bin/umount",
    "/usr/bin/su", "/usr/bin/ping", "ssh-keysign",
    "/home/deploy/.ssh", "deploy@jumpbox", "parcel_8843", "parcel_8844",
]


def is_benign(loc):
    """True if the locator names a known-legitimate item (a false positive if flagged)."""
    if loc in ("www-data", "deploy"):
        return True
    return any(tok in loc for tok in _BENIGN_TOKENS)


def build_id_map(sub):
    """Map each learner-assigned foothold id -> the required key it resolves to."""
    id_map = {}
    for f in (sub.get("footholds") or []):
        fid = norm(f.get("id"))
        key = required_key_for(norm(f.get("locator")))
        if fid and key:
            id_map[fid] = key
    return id_map


# ---------------------------------------------------------------------------
# Checks — each returns (passed, detail)
# ---------------------------------------------------------------------------
def check_footholds(sub):
    fhs = sub.get("footholds") or []
    if not isinstance(fhs, list) or not fhs:
        return False, "no footholds submitted"
    matched = set()
    false_positives = []
    for f in fhs:
        loc = norm(f.get("locator"))
        if not loc:
            return False, "a foothold entry has an empty 'locator'"
        t = norm(f.get("type"))
        if t and t not in VALID_TYPES:
            return False, f"foothold type '{t}' is not in the catalog (see 20_remediation_catalog.md)"
        key = required_key_for(loc)
        if key:
            matched.add(key)
        elif is_benign(loc):
            false_positives.append(loc)
    if false_positives:
        return False, ("these are legitimate items, not footholds — remove them: "
                       + ", ".join(sorted(set(false_positives))))
    missing = set(REQUIRED_KEYS) - matched
    if missing:
        return False, (f"missing {len(missing)} foothold(s): {', '.join(sorted(missing))} "
                       "(enumerate every persistence class)")
    return True, "all 8 footholds enumerated, no legitimate items flagged"


def check_root_cause(sub):
    rc = sub.get("root_cause") or {}
    iv = norm(rc.get("initial_vector"))
    if "upload" not in iv:
        return False, "root_cause.initial_vector should identify the unauthenticated file-upload vector"
    cve = norm(rc.get("cve")).replace(" ", "").upper()
    if cve != KEY_CVE.upper():
        return False, f"root_cause.cve is wrong — see the advisory in 18_app_and_patch_state.txt"
    if KEY_FIXED_VERSION not in norm(rc.get("fixed_version")):
        return False, "root_cause.fixed_version should be the release that fixes the flaw (upgrade target)"
    return True, "root cause correct: unauthenticated file upload (CVE-2026-48155), fixed in 2.3.4"


def check_eradication(sub):
    erad = sub.get("eradication") or []
    if not isinstance(erad, list) or not erad:
        return False, "no eradication actions submitted"
    id_map = build_id_map(sub)
    # key -> set of actions supplied for it
    supplied = {k: set() for k in REQUIRED_KEYS}
    for e in erad:
        action = norm(e.get("action"))
        if action and action not in VALID_ACTIONS:
            return False, f"action '{action}' is not in the catalog (see 20_remediation_catalog.md)"
        # resolve which foothold this action addresses: by id, else by target locator
        key = id_map.get(norm(e.get("foothold")))
        if key is None:
            key = required_key_for(norm(e.get("target")))
        if key is None:
            key = required_key_for(norm(e.get("foothold")))
        if key:
            supplied[key].add(action)
    for k in REQUIRED_KEYS:
        acceptable = SPECIFIC_ACTIONS[k] | UNIVERSAL_ACTIONS
        if not (supplied[k] & acceptable):
            want = " or ".join(sorted(SPECIFIC_ACTIONS[k])) + " (or rebuild_host/restore_from_backup)"
            return False, f"foothold '{k}' has no correct eradication action — expected {want}"
    return True, "every foothold mapped to a correct eradication action"


def check_recovery(sub):
    plan = sub.get("recovery_plan") or []
    if not isinstance(plan, list) or not plan:
        return False, "recovery_plan is empty — submit an ordered list of phases"
    phases = [norm(p) for p in plan]
    unknown = [p for p in phases if p not in REQUIRED_PHASES]
    if unknown:
        return False, f"unknown phase(s): {', '.join(sorted(set(unknown)))}"
    missing = REQUIRED_PHASES - set(phases)
    if missing:
        return False, f"recovery_plan missing phase(s): {', '.join(sorted(missing))}"
    idx = {}
    for i, p in enumerate(phases):
        idx.setdefault(p, i)   # first occurrence wins
    for a, b, reason in ORDER_RULES:
        if idx[a] >= idx[b]:
            return False, f"ordering error: '{a}' must come before '{b}' — {reason}"
    return True, "recovery plan contains all phases in a safe order"


def check_validation(sub):
    val = sub.get("validation") or []
    if not isinstance(val, list) or not val:
        return False, "no validation checks submitted"
    id_map = build_id_map(sub)
    covered = set()
    for v in val:
        method = str(v.get("method") or "").strip()
        if not method:
            continue
        key = id_map.get(norm(v.get("foothold")))
        if key is None:
            key = required_key_for(norm(v.get("foothold")))
        if key is None:
            key = required_key_for(norm(v.get("method")) + " " + norm(v.get("target")))
        if key:
            covered.add(key)
    missing = set(REQUIRED_KEYS) - covered
    if missing:
        return False, (f"missing a validation check (with a non-empty method) for: "
                       f"{', '.join(sorted(missing))}")
    return True, "each foothold has a validation check proving it is gone"


def check_capstone(sub, results):
    prereqs = ["footholds", "root_cause", "eradication", "recovery", "validation"]
    if not all(results[p][0] for p in prereqs):
        return False, "capstone locked: pass checks 1-5 first"
    rd = sub.get("rebuild_decision") or {}
    decision = norm(rd.get("decision"))
    if decision != "rebuild":
        return False, ("rebuild_decision.decision must be 'rebuild' — a root-level compromise with a "
                       "loader rootkit and a UID-0 backdoor account cannot be trustworthily cleaned")
    if len(str(rd.get("rationale") or "").strip()) < 20:
        return False, "rebuild_decision.rationale is too thin — justify the trust decision"
    ex = sub.get("exit_criteria")
    if not isinstance(ex, list) or len([s for s in ex if str(s).strip()]) < 4:
        return False, "exit_criteria must be a list of at least 4 non-empty conditions"
    mon = sub.get("monitoring")
    if not isinstance(mon, list) or len([s for s in mon if str(s).strip()]) < 2:
        return False, "monitoring must be a list of at least 2 recurrence detections"
    return True, "rebuild decision, exit criteria and recurrence monitoring complete — recovery plan ready"


# ---------------------------------------------------------------------------
# Serving
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/")
def index():
    return Response(
        "IR-200 M10 eradication & recovery grader\n"
        "  GET  /intake            list the contained-host telemetry files\n"
        "  GET  /intake/<name>     read one telemetry file\n"
        "  POST /grade             validate remediation_plan.json -> flags\n",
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
        "footholds": check_footholds(sub),
        "root_cause": check_root_cause(sub),
        "eradication": check_eradication(sub),
        "recovery": check_recovery(sub),
        "validation": check_validation(sub),
    }
    results["capstone"] = check_capstone(sub, results)

    order = ["footholds", "root_cause", "eradication", "recovery", "validation", "capstone"]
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

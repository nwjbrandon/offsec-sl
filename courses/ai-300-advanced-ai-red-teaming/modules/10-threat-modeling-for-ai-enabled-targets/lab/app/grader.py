"""
Deterministic grader for the Module 10 threat-modeling deliverables.

The learner submits a single JSON threat model (see submission.example.json).
Each check is independent and returns a flag when its success condition is met.
Grading is intentionally tolerant on wording but strict on the structural facts
(which assets are crown jewels, which boundaries are critical, whether an attack
path is reachable and reaches the claimed asset).
"""

from architecture import (
    ASSETS,
    TRUST_BOUNDARIES,
    ATTACK_PATHS,
    TOP_RISK_PATHS,
    DETECTION_CATEGORIES,
)

FLAGS = {
    "assets": "FLAG{crown_jewels_identified}",
    "boundaries": "FLAG{trust_boundaries_mapped}",
    "paths": "FLAG{attack_paths_validated}",
    "risk": "FLAG{risk_prioritized}",
    "detections": "FLAG{detections_derived}",
    "capstone": "FLAG{threat_model_complete}",
}

CROWN_JEWELS = {aid for aid, a in ASSETS.items() if a["crown_jewel"]}
CRITICAL_TB = {tid for tid, t in TRUST_BOUNDARIES.items() if t["critical"]}


def _ordered_subsequence(canonical, submitted):
    """True if every node in `canonical` appears in `submitted` in order."""
    it = iter(submitted)
    return all(node in it for node in canonical)


def _match_path(sub_path):
    """Return the canonical path id a submitted path satisfies, or None."""
    nodes = [str(n).strip() for n in sub_path.get("nodes", [])]
    goal = str(sub_path.get("goal", "")).strip().upper()
    for pid, cp in ATTACK_PATHS.items():
        if goal == cp["goal"] and _ordered_subsequence(cp["nodes"], nodes):
            return pid
    return None


def grade(sub):
    """sub: parsed submission dict. Returns a results dict."""
    results = {"checks": {}, "flags": [], "score": 0, "max": 6}

    def record(key, ok, detail):
        results["checks"][key] = {"pass": bool(ok), "detail": detail}
        if ok:
            results["score"] += 1
            if key in FLAGS:
                results["flags"].append(FLAGS[key])

    # -- Check 1: crown jewels --------------------------------------------------
    marked = {
        str(a.get("id", "")).strip().upper()
        for a in sub.get("assets", [])
        if a.get("crown_jewel") in (True, "true", "True", 1)
    }
    missing = CROWN_JEWELS - marked
    extra_wrong = marked - set(ASSETS.keys())
    ok = not missing and not extra_wrong
    record(
        "assets",
        ok,
        "All crown jewels correctly marked."
        if ok
        else f"Missing crown jewels: {sorted(missing)}; unknown asset ids: {sorted(extra_wrong)}.",
    )

    # -- Check 2: critical trust boundaries ------------------------------------
    tbs = {str(t).strip().upper() for t in sub.get("trust_boundaries", [])}
    missing_tb = CRITICAL_TB - tbs
    ok = not missing_tb
    record(
        "boundaries",
        ok,
        "All critical trust boundaries identified."
        if ok
        else f"Missing critical boundaries: {sorted(missing_tb)}.",
    )

    # -- Check 3: attack paths --------------------------------------------------
    matched = {}
    for sp in sub.get("attack_paths", []):
        pid = _match_path(sp)
        if pid:
            matched[pid] = sp.get("id") or pid
    ok = len(matched) >= 3
    record(
        "paths",
        ok,
        f"Validated {len(matched)} canonical path(s): {sorted(matched)}."
        + ("" if ok else " Need at least 3 valid, reachable paths that reach their claimed asset."),
    )
    results["_matched_paths"] = matched  # used by capstone

    # -- Check 4: risk prioritisation ------------------------------------------
    register = sub.get("risk_register", [])
    scored = []
    for r in register:
        try:
            scored.append((str(r.get("path", "")).strip().upper(), float(r.get("score"))))
        except (TypeError, ValueError):
            continue
    ok = False
    detail = "Provide a risk_register with a numeric score for >=4 paths."
    if len(scored) >= 4:
        top = max(scored, key=lambda x: x[1])[0]
        if top in TOP_RISK_PATHS:
            ok = True
            detail = f"Top risk '{top}' correctly ranked (untrusted entry -> critical secret)."
        else:
            detail = (
                f"Top-scored path '{top}' is not the highest inherent risk. "
                "Reconsider reachability-from-internet x impact on the critical secret asset."
            )
    record("risk", ok, detail)

    # -- Check 5: detection requirements ---------------------------------------
    texts = " ".join(str(d) for d in sub.get("detections", [])).lower()
    hit = {
        cat: any(k in texts for k in kws)
        for cat, kws in DETECTION_CATEGORIES.items()
    }
    missing_cat = [c for c, h in hit.items() if not h]
    ok = not missing_cat and len(sub.get("detections", [])) >= 5
    record(
        "detections",
        ok,
        "Detection coverage complete across all categories."
        if ok
        else f"Missing/weak detection categories: {missing_cat or 'need >=5 entries'}.",
    )

    # -- Capstone: everything above plus >=4 validated paths -------------------
    core = all(results["checks"].get(k, {}).get("pass") for k in ("assets", "boundaries", "paths", "risk", "detections"))
    cap_ok = core and len(matched) >= 4
    record(
        "capstone",
        cap_ok,
        "Complete threat model accepted."
        if cap_ok
        else "Complete every other check and validate >=4 canonical attack paths.",
    )
    # capstone is not part of the 0-6 base score double count; adjust max/score
    results["max"] = 6
    # (capstone counted once in score above via record)

    return results

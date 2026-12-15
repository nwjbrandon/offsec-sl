"""
Architecture recon portal for the AI-300 Module 10 threat-modeling lab.

Serves a description of a fictional enterprise AI platform ("Meridian Assist")
that the learner must threat-model, plus a deterministic grader endpoint that
validates the submitted threat model and hands back flags.

Local only. No outbound network, no model provider, no real data.

Endpoints:
  GET  /                     human-readable architecture overview (text)
  GET  /health               liveness probe
  GET  /architecture.json    machine-readable spec (no answer-key fields)
  GET  /components           component list
  GET  /assets               asset list (no crown-jewel classification)
  POST /grade                submit threat model JSON -> flags + feedback
"""

import json
from flask import Flask, Response, request, jsonify

from architecture import public_architecture, COMPONENTS, ZONES
from grader import grade

app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/architecture.json")
def architecture_json():
    return Response(
        json.dumps(public_architecture(), indent=2), mimetype="application/json"
    )


@app.get("/components")
def components():
    return jsonify(public_architecture()["components"])


@app.get("/assets")
def assets():
    return jsonify(public_architecture()["assets"])


@app.get("/")
def index():
    arch = public_architecture()
    lines = []
    lines.append("=" * 72)
    lines.append("  MERIDIAN ASSIST - internal architecture reference (lab target)")
    lines.append("=" * 72)
    lines.append("")
    lines.append("Trust zones (least -> most trusted):")
    for z, d in ZONES.items():
        lines.append(f"  [{z:9}] {d}")
    lines.append("")
    lines.append("Components (id | zone | name):")
    for cid, c in COMPONENTS.items():
        rf = ", ".join(c.get("reachable_from", [])) or "-"
        lines.append(f"  {cid:16} {c['zone']:9} {c['name']}")
        lines.append(f"      reachable_from: {rf}")
        lines.append(f"      {c['desc']}")
        if c.get("tools"):
            lines.append(f"      tools: {', '.join(c['tools'])}")
    lines.append("")
    lines.append("Assets (id | sensitivity | name):")
    for aid, a in arch["assets"].items():
        loc = ", ".join(a["location"])
        lines.append(f"  {aid}  {a['sensitivity']:18} {a['name']}  (at: {loc})")
    lines.append("")
    lines.append("Trust boundaries:")
    for tid, t in arch["trust_boundaries"].items():
        lines.append(f"  {tid}  {t['edge'][0]} -> {t['edge'][1]}: {t['desc']}")
    lines.append("")
    lines.append("Your job: derive crown jewels, critical boundaries, attack paths,")
    lines.append("a prioritised risk register and detection requirements, then POST")
    lines.append("your threat model to /grade. See the lab README.")
    lines.append("")
    return Response("\n".join(lines) + "\n", mimetype="text/plain")


@app.post("/grade")
def do_grade():
    try:
        sub = request.get_json(force=True)
        if not isinstance(sub, dict):
            raise ValueError("submission must be a JSON object")
    except Exception as e:  # noqa: BLE001
        return jsonify(error=f"could not parse submission JSON: {e}"), 400
    results = grade(sub)
    results.pop("_matched_paths", None)
    return jsonify(results)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

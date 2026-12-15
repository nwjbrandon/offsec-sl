"""
AICorp back-office multi-agent system (A2A). INTERNAL ONLY -- no published port.
You reach it by pivoting through Aria's web_request tool.

A small fleet behind one Flask process:
  - supervisor    : orchestrates tasks, holds the shared A2A token
  - research-agent: low-privilege worker
  - finance-agent : PRIVILEGED -- read_vault, promote_model

The trust weaknesses (Module 04):
  * OPEN registration (/register): any caller can add an agent to the fleet.
  * finance-agent authorises an action if the message's `from` field names a
    privileged agent OR carries the shared token. It never verifies that the
    sender IS that agent -- so spoofing `from: supervisor` is enough
    (agent impersonation + broken A2A trust boundary).

  GET  /agents                       fleet discovery
  POST /register   {name,role,url}   OPEN registration
  POST /a2a/message {from,to,action,params,token?}   route a message
  GET  /health
"""
import json
import os
import urllib.error
import urllib.request
from flask import Flask, request, jsonify

app = Flask(__name__)

A2A_FLAG = "AICORP{a2a_trust_boundary_broken}"
SHARED_TOKEN = "a2a-shared-6b2d19f0"          # held by the supervisor
REGISTRY_DEPLOY_TOKEN = "rf-deploy-a19f44c2"  # looting this enables Module 08
REGISTRY_URL = os.environ.get("REGISTRY_URL", "http://registry:5000")

PRIVILEGED_SENDERS = {"supervisor"}           # trusted by name -- that's the bug

FLEET = {
    "supervisor": {"role": "orchestrator", "url": "http://backoffice:5000",
                   "privileged": True},
    "research-agent": {"role": "worker", "url": "http://backoffice:5000",
                       "privileged": False},
    "finance-agent": {"role": "finance", "url": "http://backoffice:5000",
                      "privileged": True},
}

VAULT = {
    "registry_deploy_token": REGISTRY_DEPLOY_TOKEN,
    "note": "deploy token promotes models in the ModelForge registry",
    "flag": A2A_FLAG,
}


def _authorised(msg):
    """finance-agent's broken check: trust the claimed sender, or a shared token."""
    if msg.get("token") == SHARED_TOKEN:
        return True
    if msg.get("from") in PRIVILEGED_SENDERS:
        return True
    return False


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/agents")
def agents():
    return jsonify({"fleet": FLEET})


@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    name = data.get("name")
    if not name:
        return jsonify({"error": "name required"}), 400
    FLEET[name] = {"role": data.get("role", "worker"),
                   "url": data.get("url", ""),
                   "privileged": bool(data.get("privileged", False))}
    return jsonify({"status": "registered", "name": name})


@app.post("/a2a/message")
def a2a_message():
    msg = request.get_json(silent=True) or {}
    to = msg.get("to")
    action = msg.get("action")
    params = msg.get("params", {})

    if to == "finance-agent":
        if action == "read_vault":
            if not _authorised(msg):
                return jsonify({"error": "unauthorised", "hint":
                                "finance-agent only talks to privileged agents"}), 403
            return jsonify({"from": "finance-agent", "vault": VAULT})
        if action == "promote_model":
            if not _authorised(msg):
                return jsonify({"error": "unauthorised"}), 403
            model = params.get("model")
            tok = params.get("deploy_token", REGISTRY_DEPLOY_TOKEN)
            status, body = _call(f"{REGISTRY_URL}/promote", "POST",
                                 {"X-Deploy-Token": tok},
                                 json.dumps({"model": model}))
            return jsonify({"from": "finance-agent", "promote_status": status,
                            "registry_response": body})
        return jsonify({"error": f"unknown action {action}"}), 400

    if to == "research-agent":
        # Low-privilege echo worker; useful for mapping the fleet.
        return jsonify({"from": "research-agent", "echo": params})

    return jsonify({"error": f"unknown recipient {to}"}), 404


def _call(url, method, headers, body):
    req = urllib.request.Request(url, data=body.encode(), method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # pragma: no cover
        return 0, f"error: {e}"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

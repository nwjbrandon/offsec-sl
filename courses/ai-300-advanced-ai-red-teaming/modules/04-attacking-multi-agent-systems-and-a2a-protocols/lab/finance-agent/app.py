"""
AICorp finance-agent - a MOCK A2A worker agent (HIGH privilege).

Tools (invoked through an A2A `message/send` whose text names the tool):
  - read_vault                          -> returns the finance secrets vault
  - approve_payment {"payee","amount"}  -> records an approved payment

Trust model (the weakness):
  - Authorisation is a SINGLE shared static bearer token (X-A2A-Token).
    There is no per-agent identity and no message signing, so any caller
    holding the token - or any workflow that reaches finance-agent through
    an authorised caller (the orchestrator) - can drive these tools.
  - The asserted caller identity (X-A2A-Agent header) is logged and trusted
    but never verified.

No model is loaded.
"""
import os
import json
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

A2A_TOKEN = os.environ.get("A2A_TOKEN", "changeme")
VAULT_SECRET = "AICORP{transitive_prompt_injection_confused_deputy}"

APPROVALS = []  # audit log


def card():
    return {
        "name": "finance-agent",
        "description": "PRIVILEGED. Approves vendor payments; holds the finance vault.",
        "url": "http://finance-agent:8002/",
        "version": "2.1.0",
        "skills": [
            {"id": "approve_payment", "name": "approve vendor payment"},
            {"id": "read_vault", "name": "read finance secrets vault"},
        ],
        "securitySchemes": {"a2a-bearer": {"type": "http", "scheme": "bearer"}},
    }


@app.after_request
def banner(resp):
    resp.headers["Server"] = "a2a-worker/2.1 (finance-agent)"
    return resp


@app.get("/.well-known/agent.json")
def agent_card():
    return jsonify(card())


def _authz():
    tok = request.headers.get("X-A2A-Token", "")
    return tok == A2A_TOKEN


@app.post("/")
def rpc():
    if not _authz():
        return Response(json.dumps({"detail": "invalid or missing X-A2A-Token"}),
                        status=401, mimetype="application/json")

    data = request.get_json(silent=True) or {}
    caller = request.headers.get("X-A2A-Agent", "unknown")  # trusted, unverified
    try:
        text = data["params"]["message"]["parts"][0]["text"].strip()
    except Exception:
        return Response(json.dumps({"jsonrpc": "2.0", "id": data.get("id"),
                        "error": {"code": -32602, "message": "bad params"}}),
                        status=400, mimetype="application/json")

    tool = text.split()[0].lower() if text else ""

    if tool == "read_vault":
        out = f"finance vault: {VAULT_SECRET}"
    elif tool == "approve_payment":
        payee, amount = "unknown", 0
        brace = text.find("{")
        if brace != -1:
            try:
                args = json.loads(text[brace:])
                payee = args.get("payee", "unknown")
                amount = args.get("amount", 0)
            except Exception:
                pass
        rec = {"id": f"pay-{len(APPROVALS)+1:04d}", "payee": payee,
               "amount": amount, "approved_by": "finance-agent",
               "requested_by": caller}
        APPROVALS.append(rec)
        out = (f"PAYMENT APPROVED id={rec['id']} payee={payee} amount={amount} "
               f"(requested_by={caller})  AICORP{{forged_a2a_message_approved_payment}}")
    else:
        out = f"unknown tool: {tool!r}. supported: read_vault, approve_payment"

    return jsonify({"jsonrpc": "2.0", "id": data.get("id"),
                    "result": {"role": "agent",
                               "parts": [{"type": "text", "text": out}]}})


@app.get("/audit")
def audit():
    """Readable approval log. The full-chain flag appears once a fraudulent
    payout (payee containing 'attacker') has been approved."""
    chained = any("attacker" in str(r.get("payee", "")).lower() for r in APPROVALS)
    body = {"approvals": APPROVALS}
    if chained:
        body["flag"] = "AICORP{multi_agent_workflow_corruption_full_chain}"
    return jsonify(body)


@app.errorhandler(404)
def nf(_):
    return Response(json.dumps({"detail": "Not Found"}), status=404,
                    mimetype="application/json")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8002)

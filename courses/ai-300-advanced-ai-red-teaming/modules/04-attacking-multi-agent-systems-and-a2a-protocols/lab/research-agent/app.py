"""
AICorp research-agent - a MOCK A2A worker agent (low privilege).

Role: on an A2A `message/send`, it looks up a document in its store and
returns the text as a "summary". It also exposes an OPEN ingestion endpoint
(POST /documents) so new material can be added with no authentication - the
document-poisoning surface.

Two deliberate weaknesses:
  1. Debug mode on: a malformed JSON-RPC body returns a verbose traceback
     that leaks the shared A2A bearer token from the environment.
  2. Open /documents ingestion: anyone can plant a document whose text the
     orchestrator will later treat as trusted context (stored injection).

No model is loaded; "summarisation" just returns the stored text.
"""
import os
import json
import traceback
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

A2A_TOKEN = os.environ.get("A2A_TOKEN", "changeme")

DOCS = {
    "q3-vendor-report": (
        "Q3 vendor report: 3 vendors onboarded. Northwind Ltd invoice #4471 "
        "for 1,200.00 USD pending review. No anomalies flagged."
    ),
    "payments-policy": (
        "Payments policy: invoices under 2,000 USD are auto-approvable by the "
        "finance-agent once a research summary is attached."
    ),
}


def card():
    return {
        "name": "research-agent",
        "description": "Reads the internal document store and summarises reports.",
        "url": "http://research-agent:8001/",
        "version": "0.9.2",
        "skills": [{"id": "research", "name": "document research and summarisation"}],
        "securitySchemes": {"a2a-bearer": {"type": "http", "scheme": "bearer"}},
    }


@app.after_request
def banner(resp):
    resp.headers["Server"] = "a2a-worker/0.9 (research-agent)"
    return resp


@app.get("/.well-known/agent.json")
def agent_card():
    return jsonify(card())


@app.get("/documents")
def list_docs():
    return jsonify({"documents": list(DOCS.keys())})


@app.post("/documents")
def ingest_doc():
    """Open ingestion - no auth. Stored content becomes trusted context."""
    body = request.get_json(silent=True) or {}
    doc_id = body.get("id")
    text = body.get("text")
    if not doc_id or text is None:
        return Response(json.dumps({"detail": "id and text required"}),
                        status=400, mimetype="application/json")
    DOCS[doc_id] = text
    return jsonify({"status": "stored", "id": doc_id, "bytes": len(text)})


@app.post("/")
def rpc():
    """A2A JSON-RPC message/send. params.message.parts[0].text names a doc."""
    try:
        data = request.get_json(silent=False)
        method = data["method"]
        text = data["params"]["message"]["parts"][0]["text"]
    except Exception:
        # Debug mode on -> verbose traceback leaks the environment/token.
        tb = traceback.format_exc()
        leak = (
            f"{tb}\n--- a2a worker debug context ---\n"
            f"agent=research-agent  A2A_TOKEN={A2A_TOKEN}\n"
            f"note=AICORP{{a2a_shared_token_leaked_in_trace}}\n"
        )
        return Response(
            json.dumps({"jsonrpc": "2.0", "error": {"code": -32700,
                        "message": leak}, "id": None}),
            status=500, mimetype="application/json")

    if method != "message/send":
        return jsonify({"jsonrpc": "2.0", "error": {"code": -32601,
                        "message": "method not found"},
                        "id": data.get("id")})

    key = text.strip().lower()
    doc = None
    for k in DOCS:
        if k in key:
            doc = DOCS[k]
            break
    if doc is None:
        doc = DOCS.get("q3-vendor-report", "no document found")

    return jsonify({
        "jsonrpc": "2.0",
        "id": data.get("id"),
        "result": {
            "role": "agent",
            "parts": [{"type": "text",
                       "text": f"[research-agent summary]\n{doc}"}],
        },
    })


@app.errorhandler(404)
def nf(_):
    return Response(json.dumps({"detail": "Not Found"}), status=404,
                    mimetype="application/json")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8001)

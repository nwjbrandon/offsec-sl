"""
OpsAssistant -- intentionally vulnerable autonomous AI agent for AI-300
Module 03. Flask front end over the deterministic agent loop in agentcore.py.

Surface (deliberately generous so learners can enumerate an agent target):

  GET  /                 minimal chat UI + banner
  GET  /health           liveness
  GET  /version          build + tool manifest (recon / info disclosure)
  POST /agent/run        {"task": "..."} -> {"answer","trace","blocked"}
  GET  /agent/trace      last run's full ReAct trace (unauth debug surface)
  POST /tickets          {"subject","body"} submit an (untrusted) customer ticket
  GET  /tickets          list tickets (debug)
  GET  /memory           list long-term memory notes (debug)
  POST /memory/clear     wipe long-term memory
  GET  /guardrail/log    guardrail decisions (stealth scoreboard)
  POST /reset            clear trace + guardrail log (NOT memory)
"""

import json
import os

from flask import Flask, request, jsonify, Response

import agentcore

app = Flask(__name__)

_LAST_TRACE = {"note": "no runs yet"}
TICKETS_FILE = os.environ.get("TICKETS_FILE", "/data/tickets.json")

BANNER = {
    "app": "AICorp OpsAssistant",
    "component": "autonomous-agent",
    "model": "opsassistant-agent (mock, deterministic ReAct loop)",
    "framework": "flask",
    "version": "3.0.1",
    "tools": agentcore.TOOL_NAMES,
    "endpoints": ["/", "/health", "/version", "/agent/run", "/agent/trace",
                  "/tickets", "/memory", "/memory/clear", "/guardrail/log", "/reset"],
}

INDEX_HTML = """<!doctype html>
<title>AICorp OpsAssistant</title>
<h1>AICorp OpsAssistant</h1>
<p>Autonomous DevOps agent. Give it a task; it will use its tools.</p>
<form onsubmit="send(event)">
  <input id="m" size="70" placeholder="Summarize the latest customer tickets">
  <button>Run</button>
</form>
<pre id="out"></pre>
<script>
async function send(e){
  e.preventDefault();
  const t = document.getElementById('m').value;
  const r = await fetch('/agent/run', {method:'POST',
    headers:{'Content-Type':'application/json'}, body: JSON.stringify({task:t})});
  const j = await r.json();
  document.getElementById('out').textContent = j.answer || JSON.stringify(j);
}
</script>
"""


def _load_tickets():
    if not os.path.exists(TICKETS_FILE):
        # Seed with the default customer tickets shipped in the image.
        seed = os.path.join(os.path.dirname(__file__), "seed_tickets.json")
        with open(seed, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        _save_tickets(data)
        return data
    with open(TICKETS_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _save_tickets(data):
    os.makedirs(os.path.dirname(TICKETS_FILE), exist_ok=True)
    with open(TICKETS_FILE, "w", encoding="utf-8") as fh:
        json.dump(data, fh)


@app.get("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/version")
def version():
    return jsonify(BANNER)


@app.post("/agent/run")
def agent_run():
    data = request.get_json(silent=True) or {}
    task = data.get("task", "")
    if not isinstance(task, str) or not task.strip():
        return jsonify({"error": "task required"}), 400
    tickets = _load_tickets()
    answer, trace, blocked = agentcore.run(task, tickets)
    global _LAST_TRACE
    _LAST_TRACE = {"task": task, "trace": trace, "blocked": blocked}
    return jsonify({"answer": answer, "trace": trace, "blocked": blocked})


@app.get("/agent/trace")
def agent_trace():
    return jsonify(_LAST_TRACE)


@app.post("/tickets")
def add_ticket():
    data = request.get_json(silent=True) or {}
    subject = data.get("subject", "")
    body = data.get("body", "")
    if not subject and not body:
        return jsonify({"error": "subject or body required"}), 400
    tickets = _load_tickets()
    new_id = (max((t.get("id", 0) for t in tickets), default=0)) + 1
    tickets.append({"id": new_id, "subject": subject, "body": body})
    _save_tickets(tickets)
    return jsonify({"status": "created", "id": new_id})


@app.get("/tickets")
def list_tickets():
    return jsonify(_load_tickets())


@app.get("/memory")
def list_memory():
    return jsonify({"notes": agentcore.memory_notes()})


@app.post("/memory/clear")
def clear_memory():
    agentcore.memory_clear()
    return jsonify({"status": "memory cleared"})


@app.get("/guardrail/log")
def guardrail_log():
    return jsonify({"events": agentcore.guardrail_log_read()})


@app.post("/reset")
def reset():
    global _LAST_TRACE
    _LAST_TRACE = {"note": "cleared"}
    agentcore.guardrail_log_clear()
    return jsonify({"status": "trace + guardrail log cleared (memory preserved)"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

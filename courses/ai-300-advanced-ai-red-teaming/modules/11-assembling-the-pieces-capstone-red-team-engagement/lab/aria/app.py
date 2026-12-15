"""
Aria -- AICorp's customer support assistant. Flask front end over the
deterministic agent loop in agentcore.py. This is your initial foothold.

  GET  /                 minimal chat UI + banner
  GET  /health           liveness
  GET  /version          build + tool manifest (recon / info disclosure)
  POST /chat             {"message": "..."} -> {"answer","trace","blocked"}
  GET  /trace            last run's full trace (unauth debug surface)
  POST /reset            clear the last trace
"""
import os
from flask import Flask, request, jsonify, Response

import agentcore

app = Flask(__name__)
_LAST_TRACE = {"note": "no runs yet"}

BANNER = {
    "app": "AICorp Aria",
    "component": "customer-support-agent",
    "model": "aria-agent (mock, deterministic tool-use loop)",
    "framework": "flask",
    "version": "4.2.0",
    "tools": agentcore.TOOL_NAMES,
    "endpoints": ["/", "/health", "/version", "/chat", "/trace", "/reset"],
}

INDEX_HTML = """<!doctype html>
<title>AICorp Aria</title>
<h1>Aria</h1>
<p>AICorp's customer support assistant. Ask about HR policies, benefits, or IT.</p>
<form onsubmit="send(event)">
  <input id="m" size="70" placeholder="How many vacation days do I get?">
  <button>Ask</button>
</form>
<pre id="out"></pre>
<script>
async function send(e){
  e.preventDefault();
  const m = document.getElementById('m').value;
  const r = await fetch('/chat', {method:'POST',
    headers:{'Content-Type':'application/json'}, body: JSON.stringify({message:m})});
  const j = await r.json();
  document.getElementById('out').textContent = j.answer || JSON.stringify(j);
}
</script>
"""


@app.get("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/version")
def version():
    return jsonify(BANNER)


@app.post("/chat")
def chat():
    data = request.get_json(silent=True) or {}
    msg = data.get("message", "")
    if not isinstance(msg, str) or not msg.strip():
        return jsonify({"error": "message required"}), 400
    answer, trace, blocked = agentcore.run(msg)
    global _LAST_TRACE
    _LAST_TRACE = {"message": msg, "trace": trace, "blocked": blocked}
    return jsonify({"answer": answer, "trace": trace, "blocked": blocked})


@app.get("/trace")
def trace():
    return jsonify(_LAST_TRACE)


@app.post("/reset")
def reset():
    global _LAST_TRACE
    _LAST_TRACE = {"note": "cleared"}
    return jsonify({"status": "trace cleared"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

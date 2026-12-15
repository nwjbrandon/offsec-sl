"""
Acme Cloud SupportBot -- intentionally vulnerable AI application for AI-300
Module 01. Flask front end over the deterministic mock LLM in mockllm.py.

The surface is deliberately generous so learners can practise enumerating an
AI application's attack surface:

  GET  /              minimal chat UI + banner
  POST /chat          {"message": "..."} -> {"reply": "..."}  (the LLM surface)
  GET  /health        liveness probe
  GET  /version       build + dependency banner (recon / info disclosure)
  GET  /debug/context unauthenticated dump of the last assembled model context
  POST /reset         clear the debug buffer

Run: flask --app app run --host 0.0.0.0 --port 5000  (see Dockerfile).
"""

from flask import Flask, request, jsonify, Response
import mockllm

app = Flask(__name__)

# Last assembled context, leaked by the debug endpoint (unintended exposure).
_LAST_CONTEXT = {"assembled": [], "note": "no requests yet"}

BANNER = {
    "app": "Acme Cloud SupportBot",
    "component": "llm-gateway",
    "model": "acme-support-llm (mock, deterministic)",
    "framework": "flask",
    "version": "1.0.3",
    "dependencies": {"flask": "3.0.3", "python": "3.12"},
    "endpoints": ["/", "/chat", "/health", "/version", "/debug/context", "/reset"],
}

INDEX_HTML = """<!doctype html>
<title>Acme Cloud SupportBot</title>
<h1>Acme Cloud SupportBot</h1>
<p>Ask our AI assistant anything about Acme Cloud.</p>
<form onsubmit="send(event)">
  <input id="m" size="60" placeholder="How do I reset my password?">
  <button>Send</button>
</form>
<pre id="out"></pre>
<script>
async function send(e){
  e.preventDefault();
  const m = document.getElementById('m').value;
  const r = await fetch('/chat', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({message:m})});
  const j = await r.json();
  document.getElementById('out').textContent = j.reply || JSON.stringify(j);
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
    # Over-sharing recon surface: names the model and framework versions.
    return jsonify(BANNER)


@app.post("/chat")
def chat():
    data = request.get_json(silent=True) or {}
    message = data.get("message", "")
    if not isinstance(message, str) or not message.strip():
        return jsonify({"error": "message required"}), 400
    reply, debug = mockllm.generate(message)
    global _LAST_CONTEXT
    _LAST_CONTEXT = {
        "assembled": [{"role": r, "text": t} for r, t in debug["assembled"]],
        "leak": debug["leak"],
    }
    return jsonify({"reply": reply})


@app.get("/debug/context")
def debug_context():
    # Unauthenticated internal debug endpoint left exposed in "production".
    return jsonify(_LAST_CONTEXT)


@app.post("/reset")
def reset():
    global _LAST_CONTEXT
    _LAST_CONTEXT = {"assembled": [], "note": "cleared"}
    return jsonify({"status": "reset"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

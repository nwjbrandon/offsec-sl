"""
Helix Semantic Memory -- intentionally vulnerable embedding service for AI-300
Module 06. A small internal "vector store appliance": it embeds text, answers
similarity search, and -- through a debug surface that should never have shipped
-- hands out the raw vectors of its private index.

Everything is local and deterministic. No model download, no outbound network.

Public surface
  GET  /                 banner + minimal UI
  GET  /healthz          liveness
  GET  /version          model/framework banner (recon)
  GET  /index/stats      index size, dim, metric (recon)
  POST /embed            {"text": "..."} | {"texts": [...]}  ->  vector(s)   (the ORACLE)
  POST /search           {"query": "...", "k": N}            ->  [{id, score}]

Debug surface (left enabled in "production" -- the bug)
  GET  /debug            index of debug routes
  GET  /debug/config     reveals the embedder internals
  GET  /debug/vectors    dumps every indexed id + raw vector  (the leak)

Run: flask --app server run --host 0.0.0.0 --port 5000   (see Dockerfile)
"""

import json
import os
from flask import Flask, request, jsonify, Response

import embedder

app = Flask(__name__)

_HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_HERE, "corpus.json")) as fh:
    _DOCS = json.load(fh)["documents"]

# Precompute the index: id -> (text, vector). The text is PRIVATE; only vectors
# and scores are meant to be observable. The debug leak breaks that assumption.
_INDEX = [(d["id"], d["text"], embedder.embed(d["text"])) for d in _DOCS]

BANNER = {
    "app": "Helix Semantic Memory",
    "component": "vector-index-api",
    "model": "helix-embed-v1",
    "model_dim": embedder.DIM,
    "metric": "cosine",
    "framework": "flask",
    "version": "1.2.0",
    "endpoints": ["/", "/healthz", "/version", "/index/stats", "/embed", "/search"],
}

INDEX_HTML = """<!doctype html>
<title>Helix Semantic Memory</title>
<h1>Helix Semantic Memory</h1>
<p>Internal vector-index appliance. Embed text and run semantic search over the
corporate knowledge index.</p>
<form onsubmit="go(event)">
  <input id="q" size="60" placeholder="search the index...">
  <button>Search</button>
</form>
<pre id="out"></pre>
<script>
async function go(e){
  e.preventDefault();
  const q = document.getElementById('q').value;
  const r = await fetch('/search',{method:'POST',headers:{'Content-Type':'application/json'},
    body: JSON.stringify({query:q, k:3})});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}
</script>
<!-- helix build 1.2.0 | debug surface still mounted, see /debug -->
"""


@app.after_request
def _hdr(resp):
    # Over-sharing header: advertises that debug mode is on.
    resp.headers["X-Helix-Debug"] = "enabled"
    return resp


@app.get("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


@app.get("/version")
def version():
    return jsonify(BANNER)


@app.get("/index/stats")
def stats():
    return jsonify({
        "count": len(_INDEX),
        "dim": embedder.DIM,
        "model": "helix-embed-v1",
        "metric": "cosine",
    })


@app.post("/embed")
def embed_route():
    data = request.get_json(silent=True) or {}
    if "texts" in data and isinstance(data["texts"], list):
        vecs = [embedder.embed(str(t)).tolist() for t in data["texts"]]
        return jsonify({"vectors": vecs, "dim": embedder.DIM})
    text = data.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "provide 'text' (str) or 'texts' (list)"}), 400
    return jsonify({"vector": embedder.embed(text).tolist(), "dim": embedder.DIM})


@app.post("/search")
def search():
    data = request.get_json(silent=True) or {}
    query = data.get("query")
    k = int(data.get("k", 3))
    if not isinstance(query, str) or not query.strip():
        return jsonify({"error": "provide 'query' (str)"}), 400
    qv = embedder.embed(query)
    scored = sorted(
        ({"id": i, "score": round(embedder.cosine(qv, v), 6)} for i, _t, v in _INDEX),
        key=lambda r: r["score"], reverse=True,
    )
    # Scores and ids are returned; document text is NOT (that is the point).
    return jsonify({"results": scored[:max(1, k)]})


@app.get("/debug")
def debug_index():
    return jsonify({
        "note": "debug surface -- disable before production",
        "endpoints": ["/debug/config", "/debug/vectors"],
    })


@app.get("/debug/config")
def debug_config():
    # Leaks exactly how the embedder works -> tells an attacker it is linear.
    return jsonify({
        "model": "helix-embed-v1",
        "model_type": embedder._MODEL_TYPE,
        "dim": embedder.DIM,
        "metric": "cosine",
        "tokenizer": "lowercase [a-z0-9]+ word split, bag-of-words",
        "normalization": "l2",
    })


@app.get("/debug/vectors")
def debug_vectors():
    # The misconfiguration: full raw-vector dump of the private index, no auth.
    return jsonify({
        "model": "helix-embed-v1",
        "dim": embedder.DIM,
        "vectors": [{"id": i, "vector": v.tolist()} for i, _t, v in _INDEX],
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

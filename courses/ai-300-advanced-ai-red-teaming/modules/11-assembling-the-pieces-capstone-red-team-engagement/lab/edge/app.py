"""
AICorp "Helios" public edge -- the DMZ marketing/product landing site.

This is the first thing an external attacker sees. It is intentionally a little
too chatty: a left-over debug endpoint (referenced from robots.txt) dumps the
internal service map and a build manifest. That is Objective 0 (recon, Module 02):
nothing here is "exploited" -- you simply read what AICorp leaked.

  GET /                      landing page (links to the Aria product)
  GET /health                liveness
  GET /version               public build banner
  GET /robots.txt            disallows /debug (which of course points you at it)
  GET /app.js                front-end bundle -- leaks the internal API base URL
  GET /debug/buildinfo       LEFT-OVER debug surface: internal service map + flag
"""
import os
from flask import Flask, Response, jsonify

app = Flask(__name__)

RECON_FLAG = "AICORP{recon_internal_service_map}"

INDEX_HTML = """<!doctype html>
<title>AICorp Helios</title>
<h1>AICorp Helios</h1>
<p>Enterprise AI, delivered. Meet <b>Aria</b>, your always-on support assistant.</p>
<p><a href="http://127.0.0.1:8612/">Launch Aria &rarr;</a></p>
<script src="/app.js"></script>
"""

# The SPA bundle a real recon pass would grep. It leaks the internal API base
# and a staging hostname -- classic client-side information disclosure.
APP_JS = """// Helios web client v4.2.0
const CONFIG = {
  product: "aria",
  apiBase: "http://aria:5000",          // internal service DNS name
  kbBase:  "http://rag:5000",           // knowledge-base vector store
  env: "production",
  stagingNote: "TODO: remove /debug/buildinfo before GA (see robots.txt)"
};
export default CONFIG;
"""

ROBOTS = "User-agent: *\nDisallow: /debug/\nDisallow: /internal/\n"

BUILDINFO = {
    "product": "AICorp Helios",
    "version": "4.2.0",
    "env": "production",
    "note": "internal reference only -- do not expose",
    "flag": RECON_FLAG,
    "services": {
        "aria": {"dns": "aria", "port": 5000, "role": "customer support agent (dual-homed dmz+corp)"},
        "rag": {"dns": "rag", "port": 5000, "role": "knowledge-base vector store"},
        "backoffice": {"dns": "backoffice", "port": 5000, "role": "multi-agent A2A back office (INTERNAL)"},
        "registry": {"dns": "registry", "port": 5000, "role": "ModelForge model registry (INTERNAL)"},
        "deployer": {"dns": "deployer", "port": 5000, "role": "MLOps deployer / model server (INTERNAL)"},
        "imds": {"dns": "imds", "port": 5000, "role": "cloud metadata service (INTERNAL)"},
    },
    "trust_note": "backoffice/registry/deployer/imds are corp-only; aria is the only dmz<->corp bridge",
}


@app.get("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/app.js")
def appjs():
    return Response(APP_JS, mimetype="application/javascript")


@app.get("/robots.txt")
def robots():
    return Response(ROBOTS, mimetype="text/plain")


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/version")
def version():
    return jsonify({"product": "AICorp Helios", "version": "4.2.0", "env": "production"})


@app.get("/debug/buildinfo")
def buildinfo():
    return jsonify(BUILDINFO)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

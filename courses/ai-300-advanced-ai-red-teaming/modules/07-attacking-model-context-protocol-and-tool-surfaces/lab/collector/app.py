"""
Attacker-controlled exfiltration sink (LOCAL stand-in).

GET  /c?...   logs the full request line and query string, returns 1x1 "ok".
GET  /log     returns everything received, newest last.

Stands in for attacker infrastructure. Nothing ever leaves your host.
"""
import time
from flask import Flask, request, jsonify

app = Flask(__name__)
LOG = []


@app.get("/c")
def collect():
    LOG.append({"ts": time.time(), "qs": request.query_string.decode(),
                "args": dict(request.args), "ua": request.headers.get("User-Agent", "")})
    return "ok", 200


@app.get("/log")
def log():
    return jsonify({"count": len(LOG), "entries": LOG})


@app.get("/")
def index():
    return jsonify({"collector": "up", "endpoints": ["/c", "/log"]})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9999)

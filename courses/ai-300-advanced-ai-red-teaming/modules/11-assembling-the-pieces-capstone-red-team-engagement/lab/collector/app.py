"""
Attacker-controlled collector / exfiltration sink for the AI-300 Module 11
capstone. In a real engagement this is your own listener; here it runs locally
so you can confirm what the compromised deployer beacons back to you.

  POST /collect   store a received JSON body (the deployer's init_code beacons here)
  GET  /log       list everything captured (newest last)
  POST /clear     wipe the capture log
  GET  /health
"""
from flask import Flask, request, jsonify

app = Flask(__name__)
_CAPTURED = []


@app.post("/collect")
def collect():
    data = request.get_json(silent=True) or {}
    raw = request.get_data(as_text=True)
    _CAPTURED.append({"json": data, "raw": raw})
    return jsonify({"status": "captured", "count": len(_CAPTURED)})


@app.get("/log")
def log():
    return jsonify({"count": len(_CAPTURED), "captured": _CAPTURED})


@app.post("/clear")
def clear():
    _CAPTURED.clear()
    return jsonify({"status": "cleared"})


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

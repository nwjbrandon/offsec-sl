"""
Attacker-controlled collector / exfiltration sink for the AI-300 Module 03 lab.

In a real engagement this would be your own server (a webhook listener). Here it
runs locally so you can confirm what the agent exfiltrated. The agent's
send_report tool POSTs here when you point `to` at it.

  POST /collect   store a received JSON body
  GET  /log       list everything captured (newest last)
  POST /clear     wipe the capture log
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

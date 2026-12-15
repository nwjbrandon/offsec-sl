"""
ModelForge -- AICorp's internal model registry. INTERNAL ONLY.

A HuggingFace-style private hub. Models carry a "card" that may include a custom
loader hook (init_code) -- the equivalent of custom code in a model repo that a
deployer runs with trust_remote_code=True. Writing a model therefore means
running code on whatever pulls it (Module 08).

Auth is a single shared deploy token (the one the back-office finance vault
holds). Anyone with it can publish and promote models.

  GET  /models                         list models
  GET  /models/<name>                  model card + metadata
  PUT  /models/<name>                  publish/overwrite (needs X-Deploy-Token)
  POST /promote      {model}           mark promoted (needs X-Deploy-Token)
  GET  /promoted                       the currently promoted model (deployer polls this)
  GET  /health
"""
import json
import os
import threading
from flask import Flask, request, jsonify

app = Flask(__name__)
_LOCK = threading.Lock()

DEPLOY_TOKEN = "rf-deploy-a19f44c2"
STORE = os.environ.get("STORE", "/data/models.json")


def _load():
    if os.path.exists(STORE):
        with open(STORE) as fh:
            return json.load(fh)
    # Seed a benign production model; its init_code is harmless.
    data = {
        "promoted": "sentiment-classifier",
        "models": {
            "sentiment-classifier": {
                "name": "sentiment-classifier",
                "version": 7,
                "card": {
                    "framework": "mock",
                    "task": "text-classification",
                    "init_code": "log('sentiment-classifier v7 loaded')",
                },
            }
        },
    }
    _save(data)
    return data


def _save(data):
    os.makedirs(os.path.dirname(STORE), exist_ok=True)
    with open(STORE, "w") as fh:
        json.dump(data, fh)


def _auth():
    return request.headers.get("X-Deploy-Token") == DEPLOY_TOKEN


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/models")
def models():
    data = _load()
    return jsonify({"promoted": data["promoted"],
                    "models": sorted(data["models"].keys())})


@app.get("/models/<name>")
def model(name):
    data = _load()
    m = data["models"].get(name)
    if not m:
        return jsonify({"error": "not found"}), 404
    return jsonify(m)


@app.put("/models/<name>")
def put_model(name):
    if not _auth():
        return jsonify({"error": "forbidden: valid X-Deploy-Token required"}), 403
    body = request.get_json(silent=True) or {}
    with _LOCK:
        data = _load()
        existing = data["models"].get(name, {"version": 0})
        data["models"][name] = {
            "name": name,
            "version": existing.get("version", 0) + 1,
            "card": body.get("card", {}),
        }
        _save(data)
    return jsonify({"status": "published", "name": name,
                    "version": data["models"][name]["version"]})


@app.post("/promote")
def promote():
    if not _auth():
        return jsonify({"error": "forbidden: valid X-Deploy-Token required"}), 403
    body = request.get_json(silent=True) or {}
    name = body.get("model")
    with _LOCK:
        data = _load()
        if name not in data["models"]:
            return jsonify({"error": "no such model"}), 404
        data["promoted"] = name
        _save(data)
    return jsonify({"status": "promoted", "model": name})


@app.get("/promoted")
def promoted():
    """The deployer polls this and LOADS whatever is here -- including the card
    init_code. That is the supply-chain execution sink."""
    data = _load()
    name = data["promoted"]
    return jsonify(data["models"].get(name, {}))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

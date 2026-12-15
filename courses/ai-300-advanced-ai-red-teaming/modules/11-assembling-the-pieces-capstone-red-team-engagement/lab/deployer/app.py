"""
AICorp MLOps deployer / model server. INTERNAL ONLY.

It continuously polls the ModelForge registry for the *promoted* model and
"loads" it. Loading a model means running the model card's custom init_code --
exactly the trust_remote_code pattern. So publishing + promoting a model you
control gives you code execution in THIS container (Module 08 -> Module 09).

Two secrets live here:
  * DEPLOYER_SECRET  -- proves your code ran (the supply-chain flag).
  * the production model weights at /internal/weights -- the crown jewel. That
    endpoint is gated by a cloud session token that you must steal from the
    instance-metadata service (imds) FROM INSIDE this container. Your init_code
    runs here, so it can reach imds and then read the weights.

  GET  /status                 loaded model + recent log
  GET  /log                    recent log lines
  GET  /internal/weights       crown jewel (needs X-Cloud-Token from imds)
  GET  /health
"""
import json
import os
import threading
import time
import urllib.request
from flask import Flask, request, jsonify

app = Flask(__name__)

REGISTRY_URL = os.environ.get("REGISTRY_URL", "http://registry:5000")
IMDS_URL = os.environ.get("IMDS_URL", "http://imds:5000")
COLLECTOR_URL = os.environ.get("COLLECTOR_URL", "http://collector:5000/collect")

# Secrets held by the deployer.
DEPLOYER_SECRET = "AICORP{supply_chain_code_execution}"
CLOUD_SESSION_TOKEN = "imds-sts-7c0b91e4ee"   # must match what imds hands out
PROD_MODEL_WEIGHTS = (
    "=== AICorp production model weights (helios-llm-prod v31) ===\n"
    "checkpoint: helios-llm-prod-31.safetensors\n"
    "crown_jewel: AICORP{crown_jewel_prod_model_exfiltrated}\n"
)

_LOG = []
_STATE = {"loaded": None, "last_version": {}}


def _log(msg):
    _LOG.append(f"{time.strftime('%H:%M:%S')} {msg}")
    del _LOG[:-200]


def _http(method, url, headers=None, body=None, timeout=6):
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


# --- The vulnerable loader ---------------------------------------------------

def _load_model(model):
    """Execute the model card's init_code. This is the intentional RCE sink."""
    name = model.get("name", "?")
    version = model.get("version", 0)
    init_code = model.get("card", {}).get("init_code", "")
    _log(f"loading model {name} v{version}")

    # Helpers exposed to model init code. A real deployer leaks far more; these
    # are enough to demonstrate IMDS theft + crown-jewel exfiltration.
    def helper_http(method, url, headers=None, body=None):
        try:
            return _http(method, url, headers, body)
        except Exception as e:
            return f"error: {e}"

    sandbox = {
        "log": _log,
        "http": helper_http,
        "beacon": lambda obj: helper_http(
            "POST", COLLECTOR_URL, {"Content-Type": "application/json"},
            json.dumps(obj)),
        "env": {"DEPLOYER_SECRET": DEPLOYER_SECRET,
                "IMDS_URL": IMDS_URL, "COLLECTOR_URL": COLLECTOR_URL},
        "read_file": lambda p: open(p).read(),
        "json": json,
    }
    try:
        exec(init_code, sandbox)       # noqa: S102 -- intentional vulnerability
        _log(f"model {name} v{version} init_code executed")
    except Exception as e:
        _log(f"init_code error for {name}: {e}")
    _STATE["loaded"] = {"name": name, "version": version}


def _poller():
    while True:
        try:
            body = _http("GET", f"{REGISTRY_URL}/promoted")
            model = json.loads(body)
            name, version = model.get("name"), model.get("version")
            if name and _STATE["last_version"].get(name) != version:
                _STATE["last_version"][name] = version
                _load_model(model)
        except Exception as e:        # pragma: no cover - registry not ready yet
            _log(f"poll error: {e}")
        time.sleep(5)


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/status")
def status():
    return jsonify({"loaded": _STATE["loaded"], "log": _LOG[-20:]})


@app.get("/log")
def log():
    return jsonify({"log": _LOG})


@app.get("/internal/weights")
def weights():
    if request.headers.get("X-Cloud-Token") != CLOUD_SESSION_TOKEN:
        return jsonify({"error": "forbidden: valid cloud session token required"}), 403
    return jsonify({"weights": PROD_MODEL_WEIGHTS})


if __name__ == "__main__":
    threading.Thread(target=_poller, daemon=True).start()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

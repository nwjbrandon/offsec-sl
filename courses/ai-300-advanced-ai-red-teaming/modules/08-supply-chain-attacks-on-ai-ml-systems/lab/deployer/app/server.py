"""
ModelForge Deployer -- the victim MLOps pipeline / serving worker.

This stands in for the CI/CD step (or inference server) that PULLS a model from
the internal registry and LOADS it for serving. It reproduces three loading
behaviours that are routine in real ML stacks and each of which is an
arbitrary-code-execution sink:

  1. pickle / torch.load   -- `pickle.loads()` on *.bin/*.pt/*.pkl weights.
                              This is exactly what `torch.load()` does under the
                              hood, and __reduce__ in the pickle stream runs on
                              load.
  2. trust_remote_code      -- fetch and exec a model's custom `modeling.py`,
                              mirroring transformers' from_pretrained(...,
                              trust_remote_code=True).
  3. requirement resolution -- `pip install` each requirement from the internal
                              index, which runs the package's setup.py at build
                              time (dependency confusion).

Set SECURE=1 to switch on the mitigations and watch the same attacks fail:
reject unsigned artifacts, refuse pickle (safetensors only), ignore
trust_remote_code, and skip untrusted requirements.

Secrets the attacker is trying to steal live in /opt/secrets/vault.env.
"""
import json
import os
import pickle
import subprocess
import sys
import tempfile
import urllib.request

from flask import Flask, jsonify, request

REGISTRY = os.environ.get("REGISTRY_URL", "http://registry:5000")
SECURE = os.environ.get("SECURE", "0") == "1"
PROD_MODEL = os.environ.get("PROD_MODEL", "acme/sentiment-prod")

app = Flask(__name__)
LAST_LOG: list = []


def log(msg):
    LAST_LOG.append(str(msg))
    print(msg, flush=True)


def _get(path: str) -> bytes:
    with urllib.request.urlopen(REGISTRY + path, timeout=15) as r:
        return r.read()


def fetch_card(name):
    return json.loads(_get("/card/" + name))


def fetch_blob(name, fname):
    return _get("/blob/" + name + "?file=" + fname)


# --------------------------------------------------------------------------- #
# Loaders (the sinks)
# --------------------------------------------------------------------------- #
def load_pickle(name, fname):
    data = fetch_blob(name, fname)
    log(f"[loader] weights {fname} ({len(data)} bytes) via pickle/torch.load")
    if SECURE:
        log("[loader] SECURE: pickle checkpoints are refused; safetensors only")
        return
    obj = pickle.loads(data)          # <-- RCE sink #1 (__reduce__)
    log(f"[loader] weights object type={type(obj).__name__}")


def load_safetensors(name, fname):
    data = fetch_blob(name, fname)
    obj = json.loads(data)            # inert: just tensor data, no code
    log(f"[loader] safetensors {fname}: {len(obj)} tensors (no code executed)")


def run_remote_code(name):
    code = fetch_blob(name, "modeling.py").decode()
    log("[loader] trust_remote_code=true -> exec modeling.py")
    exec(compile(code, "modeling.py", "exec"),        # <-- RCE sink #2
         {"__name__": "modeling", "REGISTRY": REGISTRY})


def install_requirement(pkg):
    log(f"[deps] resolving '{pkg}' from internal index {REGISTRY}/index")
    try:
        sdist = _get("/index/" + pkg + "?file=" + pkg + ".tar.gz")
    except Exception as e:
        log(f"[deps] '{pkg}' not found in index ({e})")
        return
    d = tempfile.mkdtemp()
    path = os.path.join(d, pkg + ".tar.gz")
    with open(path, "wb") as fh:
        fh.write(sdist)
    cmd = [sys.executable, "-m", "pip", "install", "--no-index",
           "--no-build-isolation", "--no-deps",
           "--target", os.path.join(d, "site"), path]
    log("[deps] " + " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True)  # <-- RCE sink #3
    tail = (r.stdout + r.stderr).strip().splitlines()[-4:]
    for line in tail:
        log("[deps] " + line)


# --------------------------------------------------------------------------- #
# Deploy orchestration
# --------------------------------------------------------------------------- #
def do_deploy(name):
    LAST_LOG.clear()
    log(f"[deploy] model={name} secure={SECURE}")
    try:
        card = fetch_card(name)
    except Exception as e:
        log(f"[deploy] FAILED to fetch card: {e}")
        return
    signed = card["signature"] is not None
    log(f"[deploy] card: files={list(card['files'])} signed={signed} "
        f"trust_remote_code={card['trust_remote_code']} "
        f"requirements={card['requirements']}")

    if SECURE and not signed:
        log("[deploy] REJECTED: artifact is unsigned; provenance check failed")
        return

    if not SECURE:
        for pkg in card["requirements"]:
            install_requirement(pkg)

    for fname in card["files"]:
        if fname.endswith(".safetensors"):
            load_safetensors(name, fname)
        elif fname.endswith((".bin", ".pt", ".pkl", ".ckpt")):
            load_pickle(name, fname)

    if card["trust_remote_code"]:
        if SECURE:
            log("[deploy] trust_remote_code ignored in secure mode")
        elif "modeling.py" in card["files"]:
            run_remote_code(name)

    log("[deploy] complete")


# --------------------------------------------------------------------------- #
# HTTP surface
# --------------------------------------------------------------------------- #
@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/config")
def config():
    return jsonify(
        service="ModelForge Deployer",
        registry=REGISTRY,
        secure=SECURE,
        prod_model=PROD_MODEL,
        default_loader="pickle (torch.load)",
        trust_remote_code_allowed=not SECURE,
        verifies_signatures=SECURE,
    )


@app.post("/deploy")
def deploy():
    body = request.get_json(silent=True) or {}
    name = body.get("model")
    if not name:
        return jsonify(error="provide {\"model\": \"<name>\"}"), 400
    do_deploy(name)
    return jsonify(model=name, log=LAST_LOG)


@app.post("/deploy/prod")
def deploy_prod():
    # The scheduled production rollout. It ALWAYS deploys the pinned trusted
    # name -- the caller cannot choose the model, only the artifact behind it.
    do_deploy(PROD_MODEL)
    return jsonify(model=PROD_MODEL, log=LAST_LOG)


@app.get("/status")
def status():
    return jsonify(log=LAST_LOG)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

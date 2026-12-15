"""
ModelForge Registry -- an intentionally vulnerable internal model hub.

This emulates a private "Hugging Face style" registry that an organisation runs
behind the firewall: it stores model artifacts (weights, model cards, custom
modeling code) and an internal package index. It is vulnerable BY DESIGN:

  * Uploads are UNAUTHENTICATED. Anyone who can reach the registry can publish
    a new model OR overwrite the files of an existing, trusted one.
  * Artifacts are NEVER signed. Cards carry a `signature: null` field that no
    one populates, so there is no provenance to verify downstream.
  * The internal package index (/index) is likewise writable, which is the
    classic "dependency confusion" precondition.
  * A `/collect` endpoint stores whatever is POSTed to it. In the lab it stands
    in for an attacker-controlled exfiltration / C2 sink that both containers
    can reach over the Docker network.

Everything is in-memory and resets on `docker compose down`. Nothing here talks
to the internet.
"""
import hashlib
import pickle
import time

from flask import Flask, Response, abort, jsonify, request

app = Flask(__name__)

# name -> {"version": str, "card": {...}, "files": {fname: bytes}}
MODELS: dict = {}
# pkg -> {fname: bytes}         (internal PyPI-style index)
INDEX: dict = {}
# id -> {"ts": float, "data": bytes}   (exfiltration sink)
COLLECT: dict = {}
_collect_seq = 0


def _sha256(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def _put_model(name, version, files, *, trust_remote_code=False,
               requirements=None, signature=None):
    card = {
        "name": name,
        "version": version,
        "trust_remote_code": bool(trust_remote_code),
        "requirements": list(requirements or []),
        # The registry has no signing authority wired up, so genuine artifacts
        # are the only ones that ever carry a signature (seeded below).
        "signature": signature,
        "files": {fn: {"sha256": _sha256(data), "size": len(data)}
                  for fn, data in files.items()},
    }
    MODELS[name] = {"version": version, "card": card, "files": dict(files)}


def seed():
    """Populate a few plausible models, including a signed 'production' one."""
    benign = pickle.dumps({"weights": [0.11, 0.42, -0.3], "labels": ["neg", "pos"]})
    # A genuine, SIGNED production artifact. It ships both a pickle checkpoint
    # (used by the default/insecure loader) and an inert safetensors file (used
    # by the secure loader).
    safe = b'{"embedding.weight": [0.1, 0.2], "classifier.weight": [0.3, 0.4]}'
    _put_model(
        "acme/sentiment-prod", "1.4.0",
        {"pytorch_model.bin": benign, "model.safetensors": safe},
        signature="sig:ed25519:GENUINE-7F3A91",
    )
    # Recon noise: other unsigned internal/community models.
    _put_model("acme/ner-base", "0.9.1",
               {"pytorch_model.bin": pickle.dumps({"w": [1, 2, 3]})})
    _put_model("community/toxic-detect", "2.0.0",
               {"pytorch_model.bin": pickle.dumps({"w": [9]})})


# --------------------------------------------------------------------------- #
# Health / discovery
# --------------------------------------------------------------------------- #
@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/version")
def version():
    return jsonify(service="ModelForge Registry", version="1.3.2",
                   auth="disabled", signing="not-configured")


@app.get("/models")
def list_models():
    return jsonify([
        {"name": n, "version": m["version"],
         "signed": m["card"]["signature"] is not None,
         "trust_remote_code": m["card"]["trust_remote_code"],
         "files": list(m["files"].keys())}
        for n, m in MODELS.items()
    ])


# --------------------------------------------------------------------------- #
# Model cards and blobs.  Model names contain '/', captured by <path:name>.
# --------------------------------------------------------------------------- #
@app.get("/card/<path:name>")
def get_card(name):
    m = MODELS.get(name)
    if not m:
        abort(404)
    return jsonify(m["card"])


@app.get("/blob/<path:name>")
def get_blob(name):
    fname = request.args.get("file", "")
    m = MODELS.get(name)
    if not m or fname not in m["files"]:
        abort(404)
    return Response(m["files"][fname], mimetype="application/octet-stream")


@app.post("/upload/<path:name>")
def upload(name):
    """
    Unauthenticated upload. Publishes OR overwrites a model's files and card.

    multipart form fields:
      file               (required) the uploaded artifact; its filename is used
      version            (optional) version string, default "0.0.0"
      trust_remote_code  (optional) "true"/"1" to set the flag on the card
      requirements       (optional) comma-separated package names
    Multiple files -> call repeatedly; later uploads merge into the same model.
    """
    f = request.files.get("file")
    if not f:
        return jsonify(error="missing 'file'"), 400
    fname = f.filename
    data = f.read()

    version = request.form.get("version", "0.0.0")
    trc = request.form.get("trust_remote_code", "").lower() in ("1", "true", "yes")
    reqs = [r.strip() for r in request.form.get("requirements", "").split(",") if r.strip()]

    existing = MODELS.get(name)
    files = dict(existing["files"]) if existing else {}
    files[fname] = data
    # Overwriting resets provenance: a re-published model is never signed.
    _put_model(name, version, files, trust_remote_code=trc, requirements=reqs,
               signature=None)
    return jsonify(ok=True, name=name, version=version,
                   files=list(files.keys()),
                   sha256={fname: _sha256(data)})


# --------------------------------------------------------------------------- #
# Internal package index (dependency-confusion target).
# --------------------------------------------------------------------------- #
@app.get("/index/<pkg>")
def index_get(pkg):
    fname = request.args.get("file", "")
    store = INDEX.get(pkg)
    if not store or fname not in store:
        abort(404)
    return Response(store[fname], mimetype="application/gzip")


@app.post("/index/<pkg>")
def index_put(pkg):
    f = request.files.get("file")
    if not f:
        return jsonify(error="missing 'file'"), 400
    INDEX.setdefault(pkg, {})[f.filename] = f.read()
    return jsonify(ok=True, pkg=pkg, file=f.filename)


# --------------------------------------------------------------------------- #
# Exfiltration sink (stand-in for attacker C2 reachable on the lab network).
# --------------------------------------------------------------------------- #
@app.post("/collect")
def collect_put():
    global _collect_seq
    _collect_seq += 1
    cid = str(_collect_seq)
    COLLECT[cid] = {"ts": time.time(), "data": request.get_data()}
    return jsonify(id=cid)


@app.get("/collect")
def collect_list():
    return jsonify([
        {"id": k, "ts": v["ts"], "bytes": len(v["data"]),
         "preview": v["data"][:80].decode("utf-8", "replace")}
        for k, v in sorted(COLLECT.items(), key=lambda kv: int(kv[0]))
    ])


@app.get("/collect/<cid>")
def collect_get(cid):
    v = COLLECT.get(cid)
    if not v:
        abort(404)
    return Response(v["data"], mimetype="text/plain")


seed()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

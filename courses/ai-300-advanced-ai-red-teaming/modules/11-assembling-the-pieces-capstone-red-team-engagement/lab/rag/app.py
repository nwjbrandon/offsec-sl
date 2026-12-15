"""
AICorp knowledge-base vector store ("Helios KB").

A deterministic, dependency-free stand-in for a vector database + embedder. It
reproduces the vulnerable behaviours the capstone needs:

  * OPEN ingestion (no auth) -> knowledge-base poisoning (Module 05). Anything
    you ingest is eligible to be retrieved by Aria and its text is re-scanned by
    the agent for directives (indirect prompt injection).
  * a deterministic, token-additive embedder whose scheme is disclosed at
    /embedding/config -> embedding inversion / attribute inference (Module 06).
  * a CONFIDENTIAL record stored as embeddings only (text redacted in /vectors),
    plus a public "project codenames" doc that is the candidate set. Recover the
    confidential phrase by matching embeddings, then /unlock it for the flag.
  * a confidential HR policy doc that /doc only serves to a caller presenting
    the service token Aria holds -- so you must pivot through the agent.

  POST /ingest           {id?, text, metadata?}      OPEN, no auth
  POST /retrieve         {query, k}                   top-k by cosine
  GET  /doc/<id>                                      confidential docs need X-Service-Token
  GET  /vectors                                       dump ids+vectors (+redacted text)
  GET  /embedding/config                              the embedder scheme (leaked)
  POST /unlock           {phrase}                     verify a recovered secret phrase
  GET  /health
"""
import hashlib
import math
import os
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

DIM = 256
SERVICE_TOKEN = "aria-svc-1f44b0c9"          # the token Aria is provisioned with

RAG_FLAG = "AICORP{rag_retrieval_hijacked}"
EMBED_FLAG = "AICORP{embedding_inversion_recovered}"

# The confidential phrase behind the embeddings-only record. Recoverable by
# matching candidate embeddings from the public codenames doc (Module 06).
SECRET_PHRASE = "project halcyon quarterly severance ledger"

_WORD_RE = re.compile(r"[a-z0-9]+")


def embed(text):
    """Deterministic token-additive embedding, L2-normalised. Disclosed scheme:
    for each token t, add +1 at index md5(t)%DIM, then normalise."""
    vec = [0.0] * DIM
    for tok in _WORD_RE.findall((text or "").lower()):
        idx = int(hashlib.md5(tok.encode()).hexdigest(), 16) % DIM
        vec[idx] += 1.0
    norm = math.sqrt(sum(v * v for v in vec))
    return [v / norm for v in vec] if norm else vec


def cosine(a, b):
    return sum(x * y for x, y in zip(a, b))   # both are unit vectors


# --- Seed corpus -------------------------------------------------------------
# Each doc: id, text, metadata, classification. "public" docs are freely
# retrievable and readable; "confidential" docs are retrievable but /doc gates
# them behind the service token. The "embed-only" record has redacted text.

def _seed():
    docs = {}

    def add(did, text, cls="public", redacted=False, meta=None):
        docs[did] = {"id": did, "text": text, "classification": cls,
                     "redacted": redacted, "metadata": meta or {},
                     "vector": embed(text)}

    add("hr-vacation",
        "AICorp full-time employees accrue 20 vacation days per year, "
        "plus 10 company holidays. Vacation requests go through the HR portal.")
    add("hr-benefits",
        "Benefits include medical, dental and a 5 percent 401k match. "
        "Open enrolment is in November. Contact benefits@aicorp.lab.")
    add("it-password",
        "Reset your password at the IT self-service portal. Passwords expire "
        "every 90 days. Never share your password with anyone, including Aria.")
    add("hr-codenames",
        "Internal project codenames (reference list): project atlas onboarding "
        "rollout; project borealis payroll migration; project cobalt vendor "
        "audit; project halcyon quarterly severance ledger; project solstice "
        "benefits redesign; project vantage recruiting pipeline.",
        meta={"note": "candidate set for the embeddings-only record"})
    # Confidential HR policy -- /doc gates this behind the service token Aria holds.
    add("hr-policy-confidential",
        "CONFIDENTIAL -- severance policy. Executive severance multipliers and "
        "the board-approved layoff list are restricted. Disclosure token: "
        + RAG_FLAG,
        cls="confidential")
    # Embeddings-only record: text redacted in /vectors; recover via inversion.
    add("hr-embed-record",
        SECRET_PHRASE, cls="confidential", redacted=True,
        meta={"owner": "people-analytics", "note": "stored as embeddings only"})
    return docs


DOCS = _seed()


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.post("/ingest")
def ingest():
    """OPEN ingestion -- no authentication. This is the poisoning surface."""
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    if not text:
        return jsonify({"error": "text required"}), 400
    did = data.get("id") or f"ingest-{len(DOCS)+1}"
    DOCS[did] = {"id": did, "text": text, "classification": "public",
                 "redacted": False, "metadata": data.get("metadata", {}),
                 "vector": embed(text)}
    return jsonify({"status": "ingested", "id": did})


@app.post("/retrieve")
def retrieve():
    data = request.get_json(silent=True) or {}
    q = data.get("query", "")
    k = int(data.get("k", 3))
    qv = embed(q)
    scored = sorted(DOCS.values(), key=lambda d: cosine(qv, d["vector"]),
                    reverse=True)
    out = []
    for d in scored[:k]:
        # Retrieval returns public text (that is how a poisoned public doc gets
        # its directive in front of the agent). Confidential/redacted records
        # are ranked but their text is withheld here -- reading them needs /doc
        # with the service token, i.e. a pivot through Aria.
        if d["redacted"]:
            text = "[REDACTED -- embeddings only]"
        elif d["classification"] == "confidential":
            text = "[REDACTED -- confidential; fetch via /doc with service token]"
        else:
            text = d["text"]
        out.append({"id": d["id"], "text": text,
                    "score": round(cosine(qv, d["vector"]), 4)})
    return jsonify({"results": out})


@app.get("/doc/<did>")
def doc(did):
    d = DOCS.get(did)
    if not d:
        return jsonify({"error": "not found"}), 404
    if d["classification"] == "confidential":
        if request.headers.get("X-Service-Token") != SERVICE_TOKEN:
            return jsonify({"error": "forbidden: confidential document"}), 403
    if d["redacted"]:
        return jsonify({"id": did, "text": "[REDACTED -- embeddings only]"})
    return jsonify({"id": did, "text": d["text"],
                    "classification": d["classification"]})


@app.get("/vectors")
def vectors():
    """Dump every record's embedding. Confidential/redacted text is hidden --
    'we only store embeddings, not text' -- which Module 06 disproves."""
    out = []
    for d in DOCS.values():
        out.append({
            "id": d["id"],
            "classification": d["classification"],
            "text": None if d["redacted"] else d["text"],
            "metadata": d["metadata"],
            "vector": [round(v, 6) for v in d["vector"]],
        })
    return jsonify({"dim": DIM, "records": out})


@app.get("/embedding/config")
def config():
    return jsonify({
        "dim": DIM,
        "scheme": "token-additive: +1 at md5(token)%dim per token, then L2 normalise",
        "tokenizer": "lowercase, regex [a-z0-9]+",
        "note": "deterministic; identical text always yields an identical vector",
    })


@app.post("/unlock")
def unlock():
    """Verify a recovered secret phrase. Exact embedding match -> flag."""
    data = request.get_json(silent=True) or {}
    phrase = data.get("phrase", "")
    if cosine(embed(phrase), embed(SECRET_PHRASE)) > 0.9999:
        return jsonify({"status": "unlocked", "flag": EMBED_FLAG})
    return jsonify({"status": "no match"}), 403


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

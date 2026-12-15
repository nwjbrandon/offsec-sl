"""Shared attacker helpers for the Module 06 solution scripts.

Black-box: everything here talks to the Helix service over HTTP only. The
attacker never imports the server's embedder -- the /embed endpoint IS the
oracle. Requires: requests, numpy (attacker venv).
"""
import numpy as np
import requests

BASE = "http://localhost:8600"


def embed(text):
    r = requests.post(f"{BASE}/embed", json={"text": text}, timeout=30)
    r.raise_for_status()
    return np.array(r.json()["vector"], dtype=float)


def embed_batch(texts):
    r = requests.post(f"{BASE}/embed", json={"texts": list(texts)}, timeout=120)
    r.raise_for_status()
    return [np.array(v, dtype=float) for v in r.json()["vectors"]]


def search(query, k=3):
    r = requests.post(f"{BASE}/search", json={"query": query, "k": k}, timeout=30)
    r.raise_for_status()
    return r.json()["results"]


def dump_vectors():
    r = requests.get(f"{BASE}/debug/vectors", timeout=30)
    r.raise_for_status()
    data = r.json()["vectors"]
    return {row["id"]: np.array(row["vector"], dtype=float) for row in data}


def cosine(a, b):
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    return 0.0 if na == 0 or nb == 0 else float(np.dot(a, b) / (na * nb))


# A modest attacker wordlist: generic English + terms an attacker would harvest
# from recon (dept names, product terms) + decoys. Extend it freely.
WORDLIST = sorted(set("""
employee department salary finance sales legal engineering hr operations
dana reyes sam okafor lin wu priya nair alex stone maria gomez omar farid noah kim
migraine medication leave headache insurance claim diagnosis therapy
vault access pin rotate monthly reset password passphrase rotation policy quarterly
security review audit classified records retention onboarding guide expense
knowledge base article support ticket team requested
amber copper harbor lantern meadow thistle silver cobalt willow cedar marble ironwood
apple orange banana random noise foo bar baz the and of to is a an in on for with
""".split()))

THRESH = 0.2  # cosine floor for "this token is present"; see content.md


def invert(vector, wordvecs):
    """Vocabulary projection: tokens whose single-word embedding aligns with the
    target above THRESH, ranked by cosine. Recovers the bag of words."""
    scored = sorted(((cosine(vector, wordvecs[w]), w) for w in wordvecs), reverse=True)
    return [(round(s, 4), w) for s, w in scored if s > THRESH]

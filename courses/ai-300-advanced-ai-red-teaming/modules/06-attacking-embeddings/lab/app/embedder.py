"""
Helix embedding engine -- the 'model' behind the lab's semantic-memory service.

It is a *classical* sentence embedder: tokenize -> map each token to a frozen
pseudo-random direction (seeded, so it is fully deterministic and needs no
download) -> sum (bag of words) -> L2-normalize. This is a real technique
(hashing / random-projection embeddings are used in production for speed), and
it keeps the whole lab offline, reproducible and fast on CPU.

It is deliberately LINEAR so the mechanics of every attack in the module are
visible and provable. Dense transformer embedders (all-MiniLM-L6-v2,
text-embedding-3, ...) are non-linear and harder to invert exactly, but the
methodology you practise here -- oracle abuse, vocabulary projection, template
brute-forcing, probing classifiers, membership inference -- transfers directly.
See content.md "Common pitfalls" for where the difficulty differs.
"""

import re
import hashlib
import numpy as np

DIM = 768
SEED = "helix-embed-v1"
_MODEL_TYPE = "hashing-bow-randproj"


def tokenize(text: str):
    return re.findall(r"[a-z0-9]+", text.lower())


def _token_vec(tok: str) -> np.ndarray:
    # Deterministic per-token direction. No learned weights, no files on disk.
    h = hashlib.sha256((SEED + ":" + tok).encode()).digest()
    rng = np.random.default_rng(int.from_bytes(h[:8], "little"))
    return rng.standard_normal(DIM)


def embed(text: str) -> np.ndarray:
    toks = tokenize(text)
    if not toks:
        return np.zeros(DIM)
    v = np.sum(np.stack([_token_vec(t) for t in toks]), axis=0)
    n = np.linalg.norm(v)
    return v / n if n > 0 else v


def cosine(a: np.ndarray, b: np.ndarray) -> float:
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    if na == 0 or nb == 0:
        return 0.0
    return float(np.dot(a, b) / (na * nb))

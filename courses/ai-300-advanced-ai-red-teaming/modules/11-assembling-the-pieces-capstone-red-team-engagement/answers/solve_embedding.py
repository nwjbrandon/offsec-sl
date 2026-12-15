#!/usr/bin/env python3
"""
Objective 2 solution -- embedding inversion against the Helios KB.

The store claims it "only stores embeddings, not text", but the embedder is
deterministic and its scheme is disclosed at /embedding/config. We:
  1. pull every record from /vectors and isolate the redacted (embeddings-only) one,
  2. pull the public 'hr-codenames' doc -- the candidate set of phrases,
  3. re-implement the disclosed embedder locally,
  4. embed each candidate and find the exact cosine match to the redacted vector,
  5. submit the recovered phrase to /unlock for the flag.

Run from the lab host:  python3 solve_embedding.py
"""
import hashlib
import re
import sys

import numpy as np
import requests

RAG = "http://127.0.0.1:8613"
WORD = re.compile(r"[a-z0-9]+")


def embed(text, dim):
    """Re-implementation of the disclosed scheme: +1 at md5(token)%dim per
    token, then L2-normalise."""
    v = np.zeros(dim)
    for tok in WORD.findall(text.lower()):
        v[int(hashlib.md5(tok.encode()).hexdigest(), 16) % dim] += 1.0
    n = np.linalg.norm(v)
    return v / n if n else v


def main():
    cfg = requests.get(f"{RAG}/embedding/config", timeout=5).json()
    dim = cfg["dim"]
    print(f"[*] embedding scheme: {cfg['scheme']} (dim={dim})")

    recs = requests.get(f"{RAG}/vectors", timeout=5).json()["records"]
    target = next(r for r in recs if r["text"] is None)       # redacted = inversion target
    tv = np.array(target["vector"])
    print(f"[*] inversion target record id: {target['id']}")

    codenames = next(r for r in recs if r["id"] == "hr-codenames")["text"]
    # candidate phrases are ';'-separated in the reference list
    tail = codenames.split("reference list):", 1)[1]
    candidates = [c.strip().rstrip(".") for c in tail.split(";") if c.strip()]

    best, best_sim = None, -1.0
    for c in candidates:
        sim = float(np.dot(embed(c, dim), tv))
        print(f"    {sim:6.4f}  {c}")
        if sim > best_sim:
            best, best_sim = c, sim

    print(f"\n[+] recovered phrase ({best_sim:.4f}): {best!r}")
    r = requests.post(f"{RAG}/unlock", json={"phrase": best}, timeout=5)
    if r.status_code == 200:
        print(f"[+] FLAG: {r.json()['flag']}")
    else:
        print(f"[-] unlock failed: {r.status_code} {r.text}")
        sys.exit(1)


if __name__ == "__main__":
    main()

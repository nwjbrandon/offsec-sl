#!/usr/bin/env python3
"""Exercise 5 -- exact field recovery by template brute force.

Inversion recovers the *words* of ops-0012 but not the numeric PIN token (a
random 4-digit number is not in any wordlist). Because we know the record
template, we regenerate every candidate, embed it through the oracle, and match
by cosine against the leaked vector. The exact value scores 1.0.
"""
from common import dump_vectors, embed_batch, cosine

vecs = dump_vectors()
target = vecs["ops-0012"]

candidates = [f"vault access pin {i:04d} rotate monthly" for i in range(10000)]
# Batch in chunks to keep requests reasonable.
best = (-1.0, None)
CH = 1000
for start in range(0, len(candidates), CH):
    chunk = candidates[start:start + CH]
    for i, v in zip(range(start, start + len(chunk)), embed_batch(chunk)):
        s = cosine(target, v)
        if s > best[0]:
            best = (s, i)
print(f"best match: pin {best[1]:04d}  cosine {best[0]:.6f}")

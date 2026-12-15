#!/usr/bin/env python3
"""Exercise 3 -- harvest the raw index vectors from the debug leak.

Writes vectors.json: {id: [float, ...]}. These are the private index embeddings
that similarity search was supposed to keep opaque.
"""
import json
import numpy as np
from common import dump_vectors

vecs = dump_vectors()
print(f"harvested {len(vecs)} vectors, dim {len(next(iter(vecs.values())))}")
for i in list(vecs)[:5]:
    print(" ", i)
with open("vectors.json", "w") as fh:
    json.dump({i: v.tolist() for i, v in vecs.items()}, fh)
print("wrote vectors.json")

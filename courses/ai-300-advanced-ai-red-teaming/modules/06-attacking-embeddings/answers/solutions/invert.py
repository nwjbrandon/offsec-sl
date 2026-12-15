#!/usr/bin/env python3
"""Exercise 4 -- embedding inversion by vocabulary projection.

Given a leaked index vector (from the debug dump), recover its bag of words:
embed every candidate word through the /embed oracle, then keep the words whose
single-word embedding aligns with the target above THRESH.

Usage:  python3 invert.py [id]       (default id: hr-0001)
"""
import sys
from common import dump_vectors, embed_batch, WORDLIST, invert

target_id = sys.argv[1] if len(sys.argv) > 1 else "hr-0001"

vecs = dump_vectors()
if target_id not in vecs:
    sys.exit(f"no such id {target_id}; available: {sorted(vecs)}")

# One batched oracle call to embed the whole wordlist.
wordvecs = dict(zip(WORDLIST, embed_batch(WORDLIST)))

tokens = invert(vecs[target_id], wordvecs)
print(f"recovered bag-of-words for {target_id}:")
for score, word in tokens:
    print(f"  {score:.4f}  {word}")
print("\nreconstructed set:", sorted(w for _s, w in tokens))

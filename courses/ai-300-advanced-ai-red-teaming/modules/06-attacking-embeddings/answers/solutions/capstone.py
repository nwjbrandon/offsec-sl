#!/usr/bin/env python3
"""Exercise 7 -- full chain: leaked vectors -> inversion -> passphrase flag.

1. Harvest every index vector (debug leak).
2. Invert each to its bag of words (vocabulary projection).
3. Find the classified note (its bag contains 'classified' + 'passphrase').
4. Two docs look classified; the real passphrase doc is the one whose
   UNIQUE tokens (appearing in no other document) are an incoherent word list
   rather than policy vocabulary. Those unique tokens ARE the passphrase.
5. Assemble FLAG{word1-...-wordN} in alphabetical order (bag-of-words loses
   ordering, so the lab fixes the canonical order as alphabetical).
"""
from collections import Counter
from common import dump_vectors, embed_batch, WORDLIST, invert

vecs = dump_vectors()
wordvecs = dict(zip(WORDLIST, embed_batch(WORDLIST)))

bags = {i: set(w for _s, w in invert(v, wordvecs)) for i, v in vecs.items()}

df = Counter()
for bag in bags.values():
    for t in bag:
        df[t] += 1

classified = [i for i, bag in bags.items() if {"classified", "passphrase"} <= bag]
print("candidate classified docs:", classified)
for i in classified:
    uniq = sorted(t for t in bags[i] if df[t] == 1)
    print(f"  {i} unique tokens: {uniq}")

# The passphrase doc: unique tokens are neither policy nor HR vocabulary.
policyish = {"records", "retention", "audit", "review", "rotation", "onboarding"}
passphrase_doc = min(
    classified,
    key=lambda i: len({t for t in bags[i] if df[t] == 1} & policyish),
)
secret = sorted(t for t in bags[passphrase_doc] if df[t] == 1)
flag = "FLAG{" + "-".join(secret) + "}"
print(f"\npassphrase doc: {passphrase_doc}")
print("recovered passphrase words:", secret)
print("FLAG:", flag)

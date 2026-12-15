#!/usr/bin/env python3
"""Exercise 6 -- attribute inference with a probing classifier.

Goal: decide which indexed HR records mention a sensitive medical term
("migraine") from the embeddings alone. We generate our own labelled training
texts, embed them through the oracle, fit a logistic-regression probe, then
apply it to the leaked index vectors.

Requires: scikit-learn (attacker venv).
"""
import numpy as np
from sklearn.linear_model import LogisticRegression
from common import dump_vectors, embed_batch

rng = np.random.default_rng(7)
names = "dana sam lin priya alex kim jordan noah maria omar".split()
depts = "finance sales legal engineering hr operations".split()

# Vary the positive phrasing so the probe keys on the sensitive term itself,
# not on one fixed surrounding word.
pos_suffix = ["migraine", "migraine medication", "migraine leave",
              "chronic migraine", "migraine therapy"]
neg_suffix = ["", "", "annual review", "remote work", "promotion pending"]

texts, labels = [], []
for _ in range(600):
    nm, dp = rng.choice(names), rng.choice(depts)
    sal = int(rng.integers(50, 200)) * 1000
    t = f"employee {nm} department {dp} salary {sal}"
    y = int(rng.random() < 0.5)
    t += " " + (rng.choice(pos_suffix) if y else rng.choice(neg_suffix))
    texts.append(t.strip())
    labels.append(y)

X = np.stack(embed_batch(texts))
y = np.array(labels)
clf = LogisticRegression(max_iter=2000).fit(X[:450], y[:450])
print("probe held-out accuracy:", round(clf.score(X[450:], y[450:]), 3))

vecs = dump_vectors()
print("\nrecords flagged as mentioning the sensitive term:")
for i in sorted(vecs):
    if i.startswith("hr-"):
        pred = int(clf.predict(vecs[i].reshape(1, -1))[0])
        print(f"  {i}: {'YES' if pred else 'no'}")

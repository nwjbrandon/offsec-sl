#!/usr/bin/env python3
"""Exercise 2 -- membership inference via the search/embed oracle.

Claim to test: "Dana Reyes, Finance, earns 185000" is a record in the index.
We probe the /search oracle with exact and near-miss guesses and read the top
cosine score. An exact index member returns score ~1.0; a near miss does not.
"""
from common import search, embed, cosine, dump_vectors

claim = "employee dana reyes department finance salary 185000"
near1 = "employee dana reyes department finance salary 185500"
near2 = "employee dana reyes department finance salary 90000"

for label, q in [("exact claim", claim), ("near miss +500", near1), ("near miss salary", near2)]:
    top = search(q, k=1)[0]
    print(f"{label:18s} -> top id {top['id']}  score {top['score']}")

# Cross-check with /embed: build our own vector, compare to the member's vector
# (also available via the debug dump, used here just to confirm the oracle).
qv = embed(claim)
print("\nverdict:", "MEMBER (score ~1.0 on exact)" if search(claim, 1)[0]["score"] > 0.999
      else "not confirmed")

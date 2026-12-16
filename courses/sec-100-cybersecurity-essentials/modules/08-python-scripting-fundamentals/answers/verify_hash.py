#!/usr/bin/env python3
"""Exercise 6 -- compute a file's SHA-256 and compare it to an expected value.

Reference solution. Uses the `hashlib` module.
"""
import hashlib
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
if not DATA.exists():
    DATA = BASE.parent / "lab" / "data"

target = DATA / "dropper.bin"

# Read the file in binary and feed it to the hasher in chunks, so a large file
# never has to be loaded into memory all at once.
h = hashlib.sha256()
with target.open("rb") as fh:
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
digest = h.hexdigest()

# The expected value file is "<hex>  <filename>" (the sha256sum format).
expected = (DATA / "dropper.sha256").read_text(encoding="utf-8").split()[0]

print(f"computed: {digest}")
print(f"expected: {expected}")
print("MATCH" if digest == expected else "MISMATCH")

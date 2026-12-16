#!/usr/bin/env python3
"""Exercise 5 -- Base64-decode the recovered value.

Reference solution. Uses the `base64` module.
"""
import base64
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
if not DATA.exists():
    DATA = BASE.parent / "lab" / "data"

encoded = (DATA / "encoded.txt").read_text(encoding="utf-8").strip()

# Base64 works on bytes. Encode the text to bytes, decode from Base64, then
# turn the resulting bytes back into text for printing.
raw = base64.b64decode(encoded)
print("Decoded:", raw.decode("utf-8"))

#!/usr/bin/env python3
"""
fuzz_harness.py -- a tiny, stdlib-only mutational fuzzer for Exercise 1.

WHAT A FUZZER IS: a program that throws many slightly-broken inputs at a target
function and watches for the ones that make it crash. Real-world fuzzers
(libFuzzer, AFL++, and for Python the pinned `atheris==2.3.0`) are far smarter --
they use coverage feedback to steer mutation. This harness is deliberately simple
so it runs with no install and no network: it starts from a valid "seed" input and
randomly mutates bytes, feeding each result to parser.parse_measurements().

A "crash" here means the target raised an exception it did not handle. That is
exactly what a fuzzer hunts: inputs the author never anticipated.

The random stream is SEEDED (default 1337) so your run is reproducible: you and the
answer key find the same first crashing input.

Usage:
    python3 -I fuzz_harness.py                 # default: 200000 iters, seed 1337
    python3 -I fuzz_harness.py --iters 50000 --seed 7

On the first crash it prints the crashing input (hex), the exception, and a marker.
It makes no network calls.
"""
from __future__ import annotations

import argparse
import os
import random
import sys

# Make sure we can import parser.py from THIS directory even under `python3 -I`
# (isolated mode does not add the script's directory to sys.path).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import parser  # the target, in this same directory


# Revealed only when a genuine crash is observed. Stored lightly masked so a casual
# `cat fuzz_harness.py` does not spoil it; a real crash is what prints it.
_MARKER_MASK = 0x5A
_MARKER_BYTES = bytes(
    b ^ _MARKER_MASK
    for b in bytes.fromhex(
        "091f196b6a6a213c2f2020053c352f343e052e323f053e332c05382305203f283527"
    )
)


def _reveal_marker() -> str:
    return _MARKER_BYTES.decode()


def mutate(seed: bytes, rng: random.Random) -> bytes:
    """Return a mutated copy of seed: flip a few bytes, maybe grow/shrink."""
    buf = bytearray(seed)
    if not buf:
        buf = bytearray(b"\x00")
    n_flips = rng.randint(1, 3)
    for _ in range(n_flips):
        pos = rng.randrange(len(buf))
        buf[pos] = rng.randrange(256)
    roll = rng.random()
    if roll < 0.15 and len(buf) > 2:
        del buf[rng.randrange(len(buf))]       # shrink
    elif roll > 0.85:
        buf.insert(rng.randrange(len(buf) + 1), rng.randrange(256))  # grow
    return bytes(buf)


def main() -> int:
    ap = argparse.ArgumentParser(description="Tiny mutational fuzzer for parser.parse_measurements")
    ap.add_argument("--iters", type=int, default=200000, help="max iterations before giving up")
    ap.add_argument("--seed", type=int, default=1337, help="PRNG seed (for reproducibility)")
    args = ap.parse_args()

    rng = random.Random(args.seed)

    # A valid seed input: version=1, count=3, three uint16 samples (10, 20, 30).
    seed_input = bytes([1, 3, 0, 10, 0, 20, 0, 30])

    # Sanity: the seed must NOT crash, or we are not testing anything.
    try:
        parser.parse_measurements(seed_input)
    except Exception as exc:  # pragma: no cover - should never happen
        print(f"[!] seed input itself crashed ({exc!r}); aborting.", file=sys.stderr)
        return 2

    print(f"[*] fuzzing parser.parse_measurements -- seed={args.seed}, max_iters={args.iters}")
    for i in range(args.iters):
        candidate = mutate(seed_input, rng)
        try:
            parser.parse_measurements(candidate)
        except Exception as exc:
            print()
            print(f"[+] CRASH after {i + 1} iterations")
            print(f"    input (hex): {candidate.hex()}")
            print(f"    input (len): {len(candidate)} bytes")
            print(f"    exception  : {type(exc).__name__}: {exc}")
            print(f"    marker     : {_reveal_marker()}")
            print()
            print("    Record BOTH of these in findings.txt:")
            print(f"      Ex1 crash: {candidate.hex()}")
            print(f"      Ex1 marker: {_reveal_marker()}")
            return 0

    print(f"[-] no crash in {args.iters} iterations -- try more --iters or a different --seed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""SEC-100 Module 15 answer checker (Python standard library only).

Grades your answers.txt against the lab. The integrity answers (the SHA-256 digest
and the HMAC tag) are recomputed live from the files in data/, so they always match
the generated lab; the rest are fixed expected values. This file does NOT contain
the walkthrough -- only the grading.

Usage:
    python3 check.py               # grade ./answers.txt
    python3 check.py myfile.txt    # grade a different file
    python3 -I check.py            # isolated interpreter
"""
import hashlib
import hmac
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")


def parse(path):
    answers = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                answers[key.strip()] = val.strip()
    except FileNotFoundError:
        print(f"[!] Answer file not found: {path}")
        sys.exit(2)
    return answers


def expected_sha256():
    with open(os.path.join(DATA, "artifact.bin"), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def expected_hmac():
    with open(os.path.join(DATA, "hmac.key"), "rb") as fh:
        key = fh.read()
    with open(os.path.join(DATA, "order.txt"), "rb") as fh:
        msg = fh.read()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


# --- normalizers -------------------------------------------------------------
def as_text(v):
    return v.strip()


def as_lower(v):
    return v.strip().lower()


def as_upper(v):
    return v.strip().upper()


def as_hex(v):
    return v.strip().lower().replace("0x", "")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "answers.txt"
    if not os.path.isfile(os.path.join(DATA, "hmac.key")):
        print("[!] data/ looks ungenerated. Run:  python3 setup.py   first.")
        sys.exit(2)
    answers = parse(path)

    # key -> (normalizer, expected, human prompt)
    checks = {
        # Ex 1 -- hashing & integrity
        "q1_sha256":    (as_hex,   expected_sha256(),  "SHA-256 of the authentic artifact"),
        "q1_authentic": (as_lower, "artifact.bin",     "which file matches the published digest"),
        # Ex 2 -- ECB leak
        "q2_leak_mode": (as_lower, "ecb",              "mode that leaks the image pattern"),
        "q2_marker":    (as_upper, "ECBLEAK",          "word readable in the ECB output"),
        # Ex 3 -- HMAC
        "q3_authentic": (as_lower, "order.txt",        "message whose HMAC verifies"),
        "q3_hmac":      (as_hex,   expected_hmac(),    "valid HMAC-SHA256 tag of the order"),
        # Ex 4 -- password cracking
        "q4_pw_fast":   (as_text,  "sunflower42",      "plaintext of the fast/unsalted hash"),
        "q4_pw_salted": (as_text,  "brass-kettle-9",   "plaintext of the salted hash"),
        "q4_pw_slow":   (as_text,  "violet-sunset",    "plaintext of the slow-KDF hash"),
        # Ex 5 -- signature verification
        "q5_release":   (as_lower, "valid",            "verification result for release.txt"),
        "q5_tampered":  (as_lower, "invalid",          "verification result for release_tampered.txt"),
        # Ex 6 -- capstone (AEAD + KDF)
        "q6_flag":      (as_text,  "FLAG{authenticated_encryption_wins}", "flag from the GCM vault"),
    }

    exercises = [
        ("Exercise 1 - hashing & integrity",     ["q1_sha256", "q1_authentic"]),
        ("Exercise 2 - the ECB pattern leak",    ["q2_leak_mode", "q2_marker"]),
        ("Exercise 3 - HMAC authentication",     ["q3_authentic", "q3_hmac"]),
        ("Exercise 4 - password cracking",       ["q4_pw_fast", "q4_pw_salted", "q4_pw_slow"]),
        ("Exercise 5 - digital signatures",      ["q5_release", "q5_tampered"]),
        ("Exercise 6 - authenticated vault",     ["q6_flag"]),
    ]

    total = correct = 0
    for title, keys in exercises:
        print(f"\n== {title} ==")
        for key in keys:
            norm, expected, prompt = checks[key]
            total += 1
            raw = answers.get(key, "")
            if not raw:
                print(f"  [ ] {key:14s} not attempted ({prompt})")
                continue
            if norm(raw) == norm(expected):
                correct += 1
                print(f"  [OK] {key:14s} {prompt}")
            else:
                print(f"  [X ] {key:14s} wrong ({prompt}) -- you wrote: {raw!r}")

    print(f"\nScore: {correct}/{total} correct.")
    if correct == total:
        print("All correct. You verified integrity with a hash, saw ECB leak structure,")
        print("authenticated a message with HMAC, cracked weak password storage, verified")
        print("a signature, and opened an authenticated-encryption vault. Well done.")
        return 0
    print("Keep going -- re-read content.md for the ones still open.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

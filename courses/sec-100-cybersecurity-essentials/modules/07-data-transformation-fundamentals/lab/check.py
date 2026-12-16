#!/usr/bin/env python3
"""Self-checker for SEC-100 Module 07 lab.

Standard library only. It verifies your recovered answers WITHOUT revealing
them: it compares the SHA-256 of each value you submit against a stored digest.
A wrong answer just fails -- it never prints the correct one.

How to use:
    1. Copy answers-template.txt to answers.txt
    2. Fill in each value after the '=' (decoded flags, computed hash, etc.)
    3. Run:  python3 check.py

Keys and what they expect:
    ex1_hex_of_2026   hex digits for decimal 2026 (no 0x prefix), e.g. 'ff'
    ex1_xor_5_3       the result of 5 XOR 3 in decimal
    ex2_flag          decoded SEC100{...} from blob EX2
    ex3_base32_flag   decoded SEC100{...} from blob EX3A
    ex3_hex_flag      decoded SEC100{...} from blob EX3B
    ex4_flag          decoded SEC100{...} from blob EX4
    ex5_flag          decoded SEC100{...} from the payload field in data.json
    ex6_flag          decoded SEC100{...} from the EX6 onion
    ex7_sha256        the SHA-256 hex digest of report.txt
    ex8_filetype      the real file type of mystery.bin, e.g. 'png'
"""
import hashlib
import sys
from pathlib import Path

ANSWERS = Path("answers.txt")

# Keys whose answer is compared case-sensitively and exactly (the SEC100 flags).
CASE_SENSITIVE = {
    "ex2_flag",
    "ex3_base32_flag",
    "ex3_hex_flag",
    "ex4_flag",
    "ex5_flag",
    "ex6_flag",
}

# SHA-256 of each expected (normalised) answer. No plaintext answers live here.
EXPECTED = {
    "ex1_hex_of_2026": "ccb0940554478efd0d1f2c68c19efcd4c81e90fc7ada5f6e2bd11478a63bef06",
    "ex1_xor_5_3": "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
    "ex2_flag": "17087ab03066d79c61ba18b126cb756636381da4425444495d839c88c4b99cc0",
    "ex3_base32_flag": "49dd982ee7b21e880651007ba3c9ca58c1f94fc2055deb8d4563bf2474a305ee",
    "ex3_hex_flag": "f529e7b20d5269c61f43fd47e60ce0cd39c7ee6d8ce2e72f510c2f217f0e0700",
    "ex4_flag": "350888a6ddfadf8ab2256921658fda19f87df3948adc58df146538cc89d31f7c",
    "ex5_flag": "15fa4d7e6ce890fece2ae34535523d674d7b97a96b4912a83181ec45067e4ab9",
    "ex6_flag": "456e26f9cf7ea48bb9ae38da6cf4062f1b2d010aec253c5a8a5ec0f3a7e7504a",
    "ex7_sha256": "6b615e3defbc86f266e3cf130a195f5a5302c1761306be75a9bd28a51d75a3a7",
    "ex8_filetype": "8f8cbb7dcf46e0bc7d53265749a6c17d116093a6ba95e442764060c76fd4a86c",
}


def digest(key, value):
    norm = value.strip() if key in CASE_SENSITIVE else value.strip().lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def parse(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip()
    return out


def main():
    if not ANSWERS.exists():
        print("[FAIL] answers.txt not found. Copy answers-template.txt to answers.txt "
              "and fill it in.")
        return 1

    submitted = parse(ANSWERS.read_text(encoding="utf-8", errors="replace"))
    passed = 0
    for key, want in EXPECTED.items():
        val = submitted.get(key, "")
        if not val or val.upper().startswith("FILL"):
            print(f"[FAIL] {key}: not answered yet.")
        elif digest(key, val) == want:
            print(f"[PASS] {key}")
            passed += 1
        else:
            print(f"[FAIL] {key}: value does not match. Re-check your decoding.")

    total = len(EXPECTED)
    print(f"\nScore: {passed}/{total}")
    if passed == total:
        print("Result: ALL CHECKS PASSED -- lab complete.")
        return 0
    print("Result: NOT COMPLETE -- see [FAIL] lines above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Flag checker for the SEC-100 Module 18 lab.

Give it the flags you recovered from the lab targets; it confirms each one and,
when all four are correct, prints a completion marker. The flags are verified
by hash, so this script does not reveal them - you must enumerate the targets.

Usage (any order; quote the braces so the shell does not touch them):

    python3 -I check.py 'SEC100{...}' 'SEC100{...}' 'SEC100{...}' 'SEC100{...}'

or run with no arguments to be prompted for each flag.

Standard library only. AUTHORISED LAB USE ONLY.
"""
import hashlib
import sys

# sha256 of each expected flag. The plaintext lives only in the lab targets.
EXPECTED = {
    "FLAG1 (hidden HTTP directory, brute-forced)":
        "8754b3d86751f37585ce210e6b9148be3798e54aea1560a445c72fb4c9dbcfde",
    "FLAG2 (path disclosed by robots.txt)":
        "7f6a92214c53f9d9e7499509b2a2ff56d7c9d504605feb29409ba2cf542cd850",
    "FLAG3 (service banner on port 2121)":
        "90d0aefc549a69e6c9473e57b00a48b8934cba48b076639319d4da682bbbe6d9",
    "FLAG4 (anonymous SMB share file)":
        "afab80efa52a479e878646d8028242b7765c9ac318d0c69a19b1f44b1eabf4cd",
}

MARKER = "SEC100-RECON-SURFACE-MAPPED"


def norm(s):
    return s.strip()


def h(s):
    return hashlib.sha256(norm(s).encode()).hexdigest()


def main():
    if len(sys.argv) > 1:
        submitted = [norm(a) for a in sys.argv[1:]]
    else:
        submitted = []
        print("Paste each flag you found (blank line to stop):")
        while True:
            try:
                line = input("> ")
            except EOFError:
                break
            if not line.strip():
                break
            submitted.append(norm(line))

    submitted_hashes = {h(s) for s in submitted}

    print()
    found = 0
    for label, digest in EXPECTED.items():
        ok = digest in submitted_hashes
        found += ok
        print(f"[{'PASS' if ok else '    '}] {'found' if ok else 'missing':7} {label}")

    print(f"\n{found} / {len(EXPECTED)} flags correct.")
    if found == len(EXPECTED):
        print(f"\nAll flags recovered. Completion marker: {MARKER}")
        print("Record it in your target map. Well mapped.")
        return 0
    print("\nKeep enumerating - re-run with the flags you have plus the ones you still need.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

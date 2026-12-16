#!/usr/bin/env python3
"""
simulate_hit.py - a SAFE, BENIGN stand-in for a ransomware detonation.

================================  READ THIS  ================================
This is NOT ransomware and contains NO malware. It is a teaching prop for the
SEC-100 Module 29 lab. It does exactly one thing, to a copy of sample data you
own, so you can practise DETECTION and RECOVERY:

  * It XORs each file's bytes with a FIXED, PUBLIC one-byte key (0x5A) and
    renames the file to add a ".locked" suffix. XOR with a known key is
    TRIVIALLY REVERSIBLE (run the same transform again and you get the original
    back) - real ransomware uses strong, non-reversible encryption with a key
    you never see. The point of this lab is precisely that you should NOT rely
    on reversing the "encryption"; you recover from BACKUPS.
  * It drops a harmless, clearly-labelled note named READ_ME_RECOVERY.txt.

SAFETY RAILS:
  * It refuses to run anywhere except the lab's own data/production directory.
  * It touches only regular files inside that directory. Nothing else on your
    machine is read or written.

Usage:
    python3 simulate_hit.py            # "detonate" (lock data/production)
    python3 simulate_hit.py --reverse  # undo it in place (demo only)
============================================================================
"""
import os
import sys

KEY = 0x5A
HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "data", "production")
NOTE = "READ_ME_RECOVERY.txt"
NOTE_TEXT = (
    "*** THIS IS A LAB SIMULATION - NOT REAL RANSOMWARE ***\n\n"
    "Your files in this folder have been renamed to *.locked and their bytes\n"
    "XORed with a known key as a stand-in for a ransomware hit.\n\n"
    "Do NOT 'pay' and do NOT rely on reversing this. Recover the way you would\n"
    "in a real incident: restore the affected files from your clean backup.\n"
)


def xor_bytes(data: bytes) -> bytes:
    return bytes(b ^ KEY for b in data)


def iter_files(root):
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            yield os.path.join(dirpath, name)


def detonate():
    locked = 0
    for path in list(iter_files(TARGET)):
        if path.endswith(".locked") or os.path.basename(path) == NOTE:
            continue
        with open(path, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(xor_bytes(data))
        os.rename(path, path + ".locked")
        locked += 1
    with open(os.path.join(TARGET, NOTE), "w") as fh:
        fh.write(NOTE_TEXT)
    print(f"[sim] locked {locked} files under data/production/ and dropped {NOTE}")
    print("[sim] (reminder) this is a reversible benign stand-in; recover from backup")


def reverse():
    undone = 0
    for path in list(iter_files(TARGET)):
        if not path.endswith(".locked"):
            continue
        with open(path, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(xor_bytes(data))
        os.rename(path, path[: -len(".locked")])
        undone += 1
    note = os.path.join(TARGET, NOTE)
    if os.path.exists(note):
        os.remove(note)
    print(f"[sim] reversed {undone} files in place (demo only - backups are the real path)")


def main():
    if not os.path.isdir(TARGET):
        print("[!] data/production not found. Run from the lab directory; see README.")
        return 2
    # Hard safety rail: never operate outside the lab's own production folder.
    real = os.path.realpath(TARGET)
    if os.path.basename(real) != "production" or "data" not in real.split(os.sep):
        print("[!] refusing to run: target is not the lab data/production directory")
        return 2
    if "--reverse" in sys.argv[1:]:
        reverse()
    else:
        detonate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
extract.py - bad-character check + byte dump + API-hash helper for the PEN-300
Module 04 (Process Injection and Migration) lab.

Reads a flat shellcode binary (the raw output of `nasm -f bin`, or msfvenom
`-f raw`) and:
  * reports its length,
  * scans for a configurable bad-character set (default: 0x00 only - a remote
    injector WriteProcessMemory's the exact bytes, so unlike a delivery bug only
    the embedded-NUL-in-strings issue tends to matter; override with --bad),
  * prints the bytes as a Python bytestring and a C array so you can embed them.

It also computes the ROR-13 API hash of a name, so you can fill in the hash
constants your msgbox_x64.asm resolver compares against (and confirm your asm
hash loop agrees).

Usage:
    python extract.py msgbox.bin
    python extract.py msgbox.bin --bad 00,0a,0d
    python extract.py --hash LoadLibraryA --nul
    python extract.py --hash GetProcAddress --nul

Loopback/local lab tool only.
"""
import argparse
import sys


def ror32(v, n):
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def ror13_hash(name: str, include_nul: bool = False) -> int:
    """Classic ROR-13 hash of an ASCII export name."""
    data = name.encode("ascii") + (b"\x00" if include_nul else b"")
    h = 0
    for b in data:
        h = ror32(h, 13)
        h = (h + b) & 0xFFFFFFFF
    return h


def check_badchars(blob: bytes, bad: set) -> list:
    return [(i, b) for i, b in enumerate(blob) if b in bad]


def main():
    ap = argparse.ArgumentParser(description="Module 04 shellcode inspector")
    ap.add_argument("binfile", nargs="?", help="flat shellcode binary")
    ap.add_argument("--bad", default="00",
                    help="comma-separated bad chars in hex (default 00)")
    ap.add_argument("--hash", metavar="NAME",
                    help="print the ROR-13 hash of NAME instead of reading a file")
    ap.add_argument("--nul", action="store_true",
                    help="include the trailing NUL when hashing (match your asm loop!)")
    args = ap.parse_args()

    if args.hash:
        h = ror13_hash(args.hash, args.nul)
        print(f"ROR-13 hash of {args.hash!r} (nul={args.nul}): 0x{h:08x}")
        return

    if not args.binfile:
        ap.error("give a shellcode binary, or use --hash NAME")

    bad = {int(x, 16) for x in args.bad.split(",") if x.strip()}
    with open(args.binfile, "rb") as f:
        blob = f.read()

    print(f"[*] {args.binfile}: {len(blob)} bytes")
    hits = check_badchars(blob, bad)
    if hits:
        print(f"[!] FOUND {len(hits)} bad char(s) "
              f"(set={{{','.join(f'0x{b:02x}' for b in sorted(bad))}}}):")
        for off, b in hits[:32]:
            print(f"      offset {off} (0x{off:x}): 0x{b:02x}")
        if len(hits) > 32:
            print(f"      ... and {len(hits) - 32} more")
    else:
        print(f"[+] no bad chars from set {{{','.join(f'0x{b:02x}' for b in sorted(bad))}}}.")

    pystr = "".join(f"\\x{b:02x}" for b in blob)
    print("\n# Python:")
    print(f'shellcode = b"{pystr}"')

    print("\n/* C: */")
    rows = [blob[i:i + 12] for i in range(0, len(blob), 12)]
    print("unsigned char sc[] =")
    for r in rows:
        print('    "' + "".join(f"\\x{b:02x}" for b in r) + '"')
    print(f"    ; /* {len(blob)} bytes */")

    sys.exit(1 if hits else 0)


if __name__ == "__main__":
    main()

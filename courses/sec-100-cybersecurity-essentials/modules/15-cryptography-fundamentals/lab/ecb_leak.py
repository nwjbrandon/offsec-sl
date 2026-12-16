#!/usr/bin/env python3
"""SEC-100 Module 15 - the ECB pattern-leak demonstration (Exercise 2).

This is lab apparatus, not a solution: it builds a small structured image (a word
drawn in blocky pixels), encrypts the SAME image three ways -- AES-ECB, AES-CBC,
and AES-GCM -- and renders each ciphertext to your terminal.

Because ECB encrypts every 16-byte block independently, identical plaintext blocks
become identical ciphertext blocks, so the image's structure survives and you can
READ the word straight out of the "encrypted" output. CBC and GCM chain/stream the
blocks, so identical inputs produce different outputs and no pattern remains.

Run:   python3 ecb_leak.py          (run with -I to isolate: python3 -I ecb_leak.py)

Your task (see lab/README.md Ex 2): say which mode leaks the pattern, and read the
secret word out of that mode's rendering.
"""
from collections import Counter

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BLOCK = 16                      # AES block size in bytes
SCALE = 2                       # each font pixel -> SCALE x SCALE blocks (bigger = clearer)

# A tiny 5-row, 3-column font. '1' = foreground pixel, '0' = background.
FONT = {
    "E": ["111", "100", "111", "100", "111"],
    "C": ["111", "100", "100", "100", "111"],
    "B": ["110", "101", "110", "101", "110"],
    "L": ["100", "100", "100", "100", "111"],
    "A": ["111", "101", "111", "101", "101"],
    "K": ["101", "101", "110", "101", "101"],
}
SECRET_WORD = "ECBLEAK"         # the pattern hidden in the image

FG = b"\xff" * BLOCK            # one foreground pixel = one all-ones block
BG = b"\x00" * BLOCK            # one background pixel = one all-zeros block


def build_bitmap():
    """Return (plaintext_bytes, width_in_blocks, height_in_blocks)."""
    # Assemble the 5-row pixel grid for the word, with a 1-pixel gap between letters.
    rows = ["" for _ in range(5)]
    for i, ch in enumerate(SECRET_WORD):
        glyph = FONT[ch]
        gap = "0" if i < len(SECRET_WORD) - 1 else ""
        for r in range(5):
            rows[r] += glyph[r] + gap
    # Scale up both axes.
    scaled = []
    for r in rows:
        line = "".join(px * SCALE for px in r)
        for _ in range(SCALE):
            scaled.append(line)
    width = len(scaled[0])
    height = len(scaled)
    # Flatten to blocks, row-major.
    blocks = bytearray()
    for line in scaled:
        for px in line:
            blocks += FG if px == "1" else BG
    return bytes(blocks), width, height


def enc_ecb(key, pt):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(pt) + enc.finalize()


def enc_cbc(key, iv, pt):
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(pt) + enc.finalize()


def enc_gcm(key, nonce, pt):
    ct = AESGCM(key).encrypt(nonce, pt, None)
    return ct[: len(pt)]          # drop the 16-byte tag so block layout lines up


def render(ciphertext, width, height, ink=None):
    """Render ciphertext blocks as text.

    If `ink` (a ciphertext block value) is given, blocks equal to it print as '#'
    and everything else as ' ' -- used for ECB, where the foreground pixel always
    encrypts to the same block, so the letters show. Otherwise the most common
    block prints as ' ' and the rest as '#' -- for CBC/GCM this fills the frame,
    showing that no structure survived.
    """
    cblocks = [ciphertext[i : i + BLOCK] for i in range(0, width * height * BLOCK, BLOCK)]
    freq = Counter(cblocks)
    lines = []
    if ink is not None:
        for row in range(height):
            lines.append("".join("#" if cblocks[row * width + col] == ink else " "
                                 for col in range(width)))
    else:
        background = freq.most_common(1)[0][0]
        for row in range(height):
            lines.append("".join(" " if cblocks[row * width + col] == background else "#"
                                 for col in range(width)))
    return "\n".join(lines), len(freq)


def show(title, ciphertext, width, height, ink=None):
    art, distinct = render(ciphertext, width, height, ink)
    print(f"\n=== {title} ===")
    print(art)
    print(f"(distinct ciphertext blocks: {distinct})")


def main():
    pt, width, height = build_bitmap()
    total_blocks = width * height
    key = b"\x00" * 32            # fixed key: the demo is about the MODE, not the key
    iv = b"\x11" * 16
    nonce = b"\x22" * 12

    print(f"Image: {width} x {height} blocks ({total_blocks} blocks, {len(pt)} bytes).")
    print("The same image is encrypted three ways. Which one still shows the word?")

    ecb_fg = enc_ecb(key, FG)          # the ciphertext a foreground pixel always becomes
    show("AES-ECB  (no chaining)", enc_ecb(key, pt), width, height, ink=ecb_fg)
    show("AES-CBC  (chained, random IV in real use)", enc_cbc(key, iv, pt), width, height)
    show("AES-GCM  (authenticated stream)", enc_gcm(key, nonce, pt), width, height)

    print("\nECB keeps only a handful of distinct blocks, so the pattern -- and the")
    print("secret word -- leaks straight through. CBC and GCM produce almost all-unique")
    print("blocks, so no structure survives. Report the leaking mode and the word you read.")


if __name__ == "__main__":
    main()

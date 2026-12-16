#!/usr/bin/env python3
"""
wps_keyspace.py - compute the WPS external-registrar PIN keyspace, step by step.

This is a teaching aid for the core OSWP learning point of this module: the WPS
8-digit PIN is NOT a 10^8 secret. Two design decisions collapse it:

  1. The 8th digit is a CHECKSUM of the first seven (a Luhn-style mod-10 digit),
     so it carries no entropy: 10^8 -> 10^7 real PINs.
  2. The external registrar validates the PIN in TWO HALVES. After sending the
     first 4 digits, the protocol tells the attacker (via the M4/M6 message vs a
     NACK) whether that half is correct BEFORE the second half is checked. So the
     halves can be guessed independently and ADDED, not multiplied:
        - first half  : 4 digits                -> 10^4 = 10,000 guesses (worst case)
        - second half : 3 digits + 1 checksum   -> 10^3 =  1,000 guesses (worst case)
        - total (worst case)                     -> 10,000 + 1,000 = 11,000 guesses

11,000 online guesses is tractable in hours against an AP with no lockout/rate
limiting - which is why WPS external-registrar PIN is considered broken.

No arguments. Standard library only. Prints the derivation and the final number.
"""


def main():
    naive = 10 ** 8
    checksum_removed = 10 ** 7
    first_half = 10 ** 4          # 4 digits
    second_half = 10 ** 3         # 3 digits (the 4th of this half is the checksum)
    two_halves = first_half + second_half

    print("WPS external-registrar PIN keyspace")
    print("-----------------------------------")
    print(f"Naive 8-digit PIN space            : 10^8 = {naive:>12,}")
    print(f"8th digit is a checksum (no entropy): 10^7 = {checksum_removed:>12,}")
    print()
    print("External registrar checks two halves independently and tells the")
    print("attacker whether the FIRST half is right before the second is tried,")
    print("so the two halves ADD instead of multiply:")
    print(f"  first half  (4 digits)           : 10^4 = {first_half:>12,}")
    print(f"  second half (3 digits + checksum): 10^3 = {second_half:>12,}")
    print(f"  worst-case total                 :        {two_halves:>12,}")
    print()
    reduction = naive / two_halves
    print(f"Reduction vs naive 10^8            : {reduction:,.0f}x smaller")
    print(f"ANSWER - worst-case PIN attempts   : {two_halves}")


if __name__ == "__main__":
    main()

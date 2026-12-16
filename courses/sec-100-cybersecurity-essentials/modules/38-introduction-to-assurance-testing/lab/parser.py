#!/usr/bin/env python3
"""
parser.py -- the small "target" for the fuzzing exercise (Exercise 1).

This is a deliberately-tiny binary parser, the kind of code that sits deep inside
real software (a telemetry decoder, a file-format reader, a protocol handler).
It has ONE unhandled logic bug. Your job in Exercise 1 is NOT to read the bug out
of this file -- it is to let the fuzzer *find* it for you, the way a fuzzer finds
bugs in code nobody has time to read line by line.

Wire format decoded by parse_measurements() -- all unsigned, big-endian:

    byte 0      version      (must be 1; any other value is ignored, returns None)
    byte 1      sample_count  N, the number of samples that follow
    bytes 2..   N samples, 2 bytes each (uint16)

It returns the integer mean (floor) of the samples it reads.

The parser is careful about SHORT / TRUNCATED input (it stops cleanly). That is on
purpose: truncation is the "obvious" crash a beginner guards against. The real bug
is subtler, and that is the lesson -- fuzzing finds the case you did not think of.

Nothing in here is a secret and there is no marker hidden in this file.
"""
from __future__ import annotations


def parse_measurements(data: bytes):
    """Decode a measurement packet and return the floor mean of its samples.

    Raises on malformed input in exactly one case -- that case is the exercise.
    """
    if len(data) < 2:
        return None                      # too short to hold a header: ignored, not a crash

    version = data[0]
    if version != 1:
        return None                      # unknown protocol version: ignored, not a crash

    count = data[1]
    samples = []
    for i in range(count):
        off = 2 + i * 2
        if off + 2 > len(data):
            break                        # truncated sample: stop cleanly, do NOT crash
        samples.append((data[off] << 8) | data[off + 1])

    total = sum(samples)
    return total // count                # <-- unhandled: what if count is 0?


if __name__ == "__main__":
    # A couple of valid examples, so you can see the happy path.
    print(parse_measurements(bytes([1, 3, 0, 10, 0, 20, 0, 30])))  # mean of 10,20,30 -> 20
    print(parse_measurements(bytes([1, 1, 0, 42])))                # mean of 42 -> 42
    print(parse_measurements(bytes([9, 3, 0, 10])))                # wrong version -> None

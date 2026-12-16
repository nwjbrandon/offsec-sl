#!/usr/bin/env python3
"""
check.py -- self-checker for SEC-100 Module 32 (Industrial Control Systems and OT).

Create a file called findings.txt in this directory and paste into it what you
recover as you work the exercises:
  * the two SEC100{...} markers (one you READ, one that appears after your WRITE),
  * and, for the pcap exercise, the register the attacker wrote, the value, the
    function-code name, and the coil write.
Then run:

    python3 -I check.py

It confirms you reached each exercise's measurable success condition. It never
tells you HOW to get there. It makes no network calls and reads only
./findings.txt.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FINDINGS = os.path.join(HERE, "findings.txt")

CHECKS = [
    ("Ex2  read-marker flag",
     lambda t: "SEC100{m0dbus_trusts_everyone}" in t,
     "read + ASCII-decode the planted marker in the holding registers (no creds)"),
    ("Ex3  unauthenticated-write proof flag",
     lambda t: "SEC100{unauth_write_moved_the_plc}" in t,
     "drive the pump setpoint over the safe limit, then read the register the PLC reveals"),
    ("Ex4  pcap: register written",
     lambda t: re.search(r"\b40\b", t) and "1337" in t,
     "name the register the captured write touched (40) and the value it set (1337)"),
    ("Ex4  pcap: write function code",
     lambda t: re.search(r"write single register|fc0?6|0x06|\bfc 6\b", t, re.I),
     "identify the write command's function code (6 = Write Single Register)"),
    ("Ex4  pcap: coil write",
     lambda t: re.search(r"coil", t, re.I) and re.search(r"write single coil|fc0?5|0x05|\bfc 5\b", t, re.I),
     "identify the other write in the capture (FC 5 = Write Single Coil)"),
]


def main():
    if not os.path.exists(FINDINGS):
        print("No findings.txt found in this directory.")
        print("Create it and paste in your markers/findings, then re-run. Example:")
        print("    echo 'SEC100{...}' >> findings.txt")
        sys.exit(2)

    with open(FINDINGS, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()

    passed = 0
    for name, test, hint in CHECKS:
        ok = bool(test(text))
        passed += ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  -- still need to: {hint}"))

    print(f"\n{passed}/{len(CHECKS)} checks passed.")
    sys.exit(0 if passed == len(CHECKS) else 1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
check.py - offline grader for the SEC-100 Module 31 firmware-analysis lab.

It reads your answers from submission.json (copy submission.template.json and
fill it in) and grades what you RECOVERED from firmware.bin:

  1. marker            - the planted EMBEDDED_LAB_MARKER{...} string
  2. admin_password    - the hardcoded web-admin password
  3. api_key           - the hardcoded cloud/companion-app API key
  4. insecure_service  - the remote-management service left enabled by default

Every answer is graded against a stored SHA-256 of the normalized value, so the
answers are NOT sitting in this file - you have to extract them from the image.
Normalization is: strip surrounding whitespace, lower-case. (So "Telnet" and
"telnet " both match for the service; the password/key/marker are case-folded
too, so recover them verbatim and you are fine.)

As a bonus, if ./extracted/ exists the script sanity-checks that you actually
unpacked the rootfs (it looks for etc/config/device.conf under it).

Run:  python3 check.py
Worked solutions live in ../answers/ once you want to check your reasoning.
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SUB = os.path.join(HERE, "submission.json")

# SHA-256 of the normalized (strip+lower) correct answers.
HASHES = {
    "marker": "b743cb04dfd1b962c79dfeee88de3d32d6bf5d3c796339842d15e5df3d3d0a0e",
    "admin_password": "f8910e9c2df0c11b847695acbb648290a05f7738dfc810f034319d12e3e19e56",
    "api_key": "81825b27179bdb43b55a6f2af83c0a00893b4e729fe78706b20072f48a97dfca",
    "insecure_service": "5a4f77d09a9b2832e2e548152026ceb71b9bcea7d2cadf4b44cc8d23c428001d",
}

LABELS = {
    "marker": "Exercise 3  planted marker",
    "admin_password": "Exercise 4  hardcoded admin password",
    "api_key": "Exercise 4  hardcoded cloud API key",
    "insecure_service": "Exercise 5  insecure default service",
}


def norm(value):
    return hashlib.sha256(str(value).strip().lower().encode()).hexdigest()


def main():
    if not os.path.exists(SUB):
        print("[!] submission.json not found.")
        print("    cp submission.template.json submission.json  and fill it in.")
        return 1

    with open(SUB) as fh:
        try:
            sub = json.load(fh)
        except json.JSONDecodeError as exc:
            print(f"[!] submission.json is not valid JSON: {exc}")
            return 1

    passed = 0
    for key in ("marker", "admin_password", "api_key", "insecure_service"):
        got = sub.get(key, "")
        ok = bool(got) and norm(got) == HASHES[key]
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {LABELS[key]}")
        passed += ok

    # Bonus: did you actually unpack the rootfs on disk?
    extracted_conf = None
    for root, _dirs, files in os.walk(os.path.join(HERE, "extracted")):
        if "device.conf" in files:
            extracted_conf = os.path.join(root, "device.conf")
            break
    if extracted_conf:
        print(f"  [ ok ] found an unpacked rootfs: {os.path.relpath(extracted_conf, HERE)}")
    else:
        print("  [info] no ./extracted/ rootfs found (optional sanity check)")

    print(f"\n{passed}/4 graded checks passed.")
    if passed == 4:
        print("All recovered. You unpacked the firmware and found every planted secret.")
        return 0
    print("Keep going - re-read the extracted files. Solutions: ../answers/README.md")
    return 1


if __name__ == "__main__":
    sys.exit(main())

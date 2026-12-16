#!/usr/bin/env python3
"""
SEC-100 Module 21 - Defense Evasion lab checker.

Grades the detections you recovered from the telemetry in ./telemetry/.
It does NOT reveal the answers: it compares a salted SHA-256 of each value you
submit against a stored hash and prints PASS / FAIL per item. You can run it as
often as you like.

Stdlib only. Run it with an isolated interpreter so nothing in the working
directory can be imported:

    python3 -I check.py              # grade ./findings.json
    python3 -I check.py --template   # write a blank findings.json to fill in
    python3 -I check.py path/to/findings.json

findings.json schema (strings):
{
  "decoded_marker":     "the SEC100{...} string the base64 command decodes to",
  "ps_enc_marker":      "the SEC100{...} string the PowerShell -enc blob decodes to",
  "lolbin":             "name of the living-off-the-land binary abused to download",
  "logclear_event_id":  "the Windows Event ID that records 'audit log was cleared'",
  "timestomped_file":   "full path of the file whose timestamps were tampered",
  "masquerade_image":   "full image path of the masquerading process"
}
"""
import hashlib
import json
import sys

SALT = "sec100-m21-defense-evasion"

# Salted SHA-256 of each normalised expected value. Answers are not stored here.
EXPECTED = {
    "decoded_marker":    "3f282a8ffd02405833d6dae498fe3c9f42e1a1b980466c0503cf2cba0192b2bc",
    "ps_enc_marker":     "0ae4bca4733b21061f44df31f95cf337f113874985b882ac2b157aaaeed0a8cd",
    "lolbin":            "50cf006f453b20f3da3f8bbc94e635f8a6cafeee4b3fecbcd7729723f4e37736",
    "logclear_event_id": "fdc8938550f131ab148106fffa238504237545c2d58fdedc7efbdb584a8b7bc2",
    "timestomped_file":  "062bc4421338005055c07647015b8174be6a8712c3d3c1cd564403a8ab5eaf97",
    "masquerade_image":  "57c44cf09e5f1ee3ec022e5716f7ab6ec59e34bcd961531553f20860ac1d317a",
}

HINTS = {
    "decoded_marker":    "Decode the base64 blob in the Linux process log / shell history, then run it (or read it) to see the printed marker.",
    "ps_enc_marker":     "The Windows -enc blob is base64 of UTF-16LE text. Decode it (utf-16-le) to read the marker.",
    "lolbin":            "A trusted, signed Windows binary is being used to download a file in sysmon.jsonl. Name that binary.",
    "logclear_event_id": "Look in security_events.jsonl for the message 'The audit log was cleared'. Report its EventID.",
    "timestomped_file":  "In filesystem.csv, find the file whose mtime is years older than its ctime. Report its path.",
    "masquerade_image":  "A process in sysmon.jsonl uses a legitimate system name but runs from the wrong directory with the wrong parent. Report its full Image path.",
}


def normalise(key, value):
    v = str(value).strip().lower().replace("\\", "/")
    if key == "lolbin":
        v = v.rsplit("/", 1)[-1]          # drop any path
        if v.endswith(".exe"):
            v = v[:-4]                    # drop extension
    if key in ("timestomped_file", "masquerade_image"):
        v = v.rstrip("/")
    return v


def grade(findings):
    passed = 0
    print("=" * 60)
    print("SEC-100 M21 Defense Evasion - detection check")
    print("=" * 60)
    for key in EXPECTED:
        submitted = findings.get(key, "")
        if not str(submitted).strip():
            print(f"[ -- ] {key}: (not answered)")
            print(f"       hint: {HINTS[key]}")
            continue
        got = hashlib.sha256((SALT + normalise(key, submitted)).encode()).hexdigest()
        if got == EXPECTED[key]:
            print(f"[ OK ] {key}")
            passed += 1
        else:
            print(f"[FAIL] {key}: '{submitted}' is not correct")
            print(f"       hint: {HINTS[key]}")
    print("-" * 60)
    print(f"Score: {passed}/{len(EXPECTED)}")
    print("=" * 60)
    return passed == len(EXPECTED)


TEMPLATE = {k: "" for k in EXPECTED}


def main(argv):
    if "--template" in argv:
        with open("findings.json", "w") as fh:
            json.dump(TEMPLATE, fh, indent=2)
            fh.write("\n")
        print("Wrote blank findings.json - fill in each field and re-run `python3 -I check.py`.")
        return 0
    path = next((a for a in argv[1:] if not a.startswith("-")), "findings.json")
    try:
        with open(path) as fh:
            findings = json.load(fh)
    except FileNotFoundError:
        print(f"No '{path}' found. Create one with: python3 -I check.py --template")
        return 2
    except json.JSONDecodeError as exc:
        print(f"'{path}' is not valid JSON: {exc}")
        return 2
    ok = grade(findings)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""
detect.py - offline macro triage tool + grader for PEN-300 Module 02.

This is a DEFENSIVE teaching tool. It parses VBA *source text* (the .vba files in
samples/, or any .vba you export from your own document) the way olevba triages a
real macro, and it grades the lab's detection exercises. Everything is Python
standard library; nothing to install; fully offline.

Two modes:

  python3 detect.py scan samples/03_obfuscated.vba
        Static triage of one .vba file: autoexec entry points, suspicious APIs,
        obfuscation indicators, a decoded-string guess, an mraptor-style verdict,
        and a source-vs-pcode stomping check (if a *.pcode.txt sidecar exists).

  python3 detect.py grade
        Reads submission.json (copy submission.template.json and fill it in) and
        grades the four detection exercises. Classification is recomputed from the
        samples (objective); the decoded marker and the stomped-sample answer are
        checked against stored SHA-256 hashes, so they are not sitting in this file.

NOTE on sample 04: real VBA stomping hides malicious P-CODE behind blanked SOURCE.
We cannot ship a binary OLE2 p-code blob as text, so the lab simulates the split
with a 04_stomped.pcode.txt sidecar. detect.py evaluates the p-code when present.
"""

import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")

# --- stored answers (hashes only; plaintext is not in this file) -------------
DECODED_MARKER_SHA256 = "e0cbcc3760c1ee33e31b6d10f8d923cfc67bc4fa17c44c0fdae7948b55e2ccb5"
STOMPED_SAMPLE_SHA256 = "15d39e86ba2597571bde6bd9cc41269fd5ded5186d8a82e064dc7f318f18972b"

# --- indicator keyword sets (lowercased match) -------------------------------
AUTOEXEC = [
    "document_open", "autoopen", "auto_open", "workbook_open",
    "autoexec", "document_close", "auto_close", "workbook_activate",
]
EXECUTE = [
    "wscript.shell", "shell(", "shell ", "vba.shell", ".run", "createobject",
    "shellexecute", ".exec", "createprocess", "winexec",
]
WRITE = [
    "for output", "filesystemobject", "createtextfile", "adodb.stream",
    "savetofile", "urldownloadtofile", ".write", "open \"",
]
NETWORK = [
    "urldownloadtofile", "xmlhttp", "winhttprequest", "msxml2", "http://",
    "https://", "inet", "serverxmlhttp",
]
OBFUSCATION = ["chr(", "strreverse", "xor", "base64", "decode", "chrw(", "asc("]
WIN32_DECLARE = ["declare ptrsafe", "declare function", "declare sub"]


def _read(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _hits(text, keywords):
    low = text.lower()
    return sorted({k for k in keywords if k in low})


def decode_chr_string(text):
    """Best-effort recovery of a Chr()-encoded string, honouring one StrReverse."""
    codes = re.findall(r"chr\(\s*(\d+)\s*\)", text, flags=re.IGNORECASE)
    if not codes:
        return None
    s = "".join(chr(int(c)) for c in codes)
    if "strreverse" in text.lower():
        s = s[::-1]
    return s


def pcode_sidecar(vba_path):
    base = vba_path[:-4] if vba_path.lower().endswith(".vba") else vba_path
    cand = base + ".pcode.txt"
    return cand if os.path.exists(cand) else None


def verdict_for(text):
    """mraptor-style verdict: autoexec AND (execute OR write OR string obfuscation).

    An autoexec macro that only pops a message box is benign; one that also
    spawns/writes, or hides its strings with Chr()/StrReverse, is flagged.
    """
    auto = _hits(text, AUTOEXEC)
    ex = _hits(text, EXECUTE)
    wr = _hits(text, WRITE)
    ob = _hits(text, OBFUSCATION)
    low = text.lower()
    obfuscates = ("chr(" in low) or ("strreverse" in low)
    malicious = bool(auto) and (bool(ex) or bool(wr) or obfuscates)
    return "malicious" if malicious else "benign", auto, ex, wr, ob


def effective_verdict(vba_path):
    """Verdict accounting for stomping: if source is clean but p-code is hostile,
    use the p-code and report a mismatch."""
    src = _read(vba_path)
    sv, auto, ex, wr, ob = verdict_for(src)
    side = pcode_sidecar(vba_path)
    mismatch = False
    if side:
        pv, pauto, pex, pwr, pob = verdict_for(_read(side))
        if pv == "malicious" and sv == "benign":
            mismatch = True
            return "malicious", mismatch, (pauto, pex, pwr, pob)
        if pv == "malicious":
            return "malicious", mismatch, (pauto, pex, pwr, pob)
    return sv, mismatch, (auto, ex, wr, ob)


def scan(path):
    if not os.path.exists(path):
        print("no such file: %s" % path)
        return 2
    text = _read(path)
    print("== detect.py scan: %s ==" % os.path.basename(path))
    auto = _hits(text, AUTOEXEC)
    ex = _hits(text, EXECUTE)
    wr = _hits(text, WRITE)
    net = _hits(text, NETWORK)
    ob = _hits(text, OBFUSCATION)
    dec = _hits(text, WIN32_DECLARE)

    def line(label, hits):
        print("  %-14s %s" % (label, ", ".join(hits) if hits else "-"))

    line("autoexec", auto)
    line("execute", ex)
    line("write", wr)
    line("network", net)
    line("obfuscation", ob)
    line("win32 decl", dec)

    guess = decode_chr_string(text)
    if guess is not None:
        print("  decoded      \"%s\"" % guess)

    side = pcode_sidecar(path)
    if side:
        print("  p-code       sidecar present: %s" % os.path.basename(side))

    final, mismatch, _ = effective_verdict(path)
    if mismatch:
        print("  !! SOURCE/P-CODE MISMATCH: source looks clean, p-code is hostile (stomping)")
    print("  VERDICT      %s" % final.upper())
    return 0


# ---------------------------------------------------------------------------
def grade():
    sub_path = os.path.join(HERE, "submission.json")
    if not os.path.exists(sub_path):
        print("submission.json not found. Copy submission.template.json to "
              "submission.json and fill it in.")
        return 2
    try:
        sub = json.loads(_read(sub_path))
    except json.JSONDecodeError as e:
        print("submission.json is not valid JSON: %s" % e)
        return 2

    results = []

    # [1/4] classification - recomputed objectively from the samples
    expected = {}
    for name in ("01_hello.vba", "02_calc.vba", "03_obfuscated.vba", "04_stomped.vba"):
        expected[name], _, _ = effective_verdict(os.path.join(SAMPLES, name))
    given = {k: str(v).strip().lower() for k, v in sub.get("classification", {}).items()}
    ok_class = given == expected
    results.append(("Classification (4 samples)", ok_class))
    if not ok_class:
        wrong = [n for n in expected if given.get(n) != expected[n]]
        if wrong:
            print("    (classification differs for: %s)" % ", ".join(wrong))
        else:
            print("    (missing or extra sample entries)")

    # [2/4] decoded marker from sample 03
    dm = str(sub.get("decoded_marker", "")).strip()
    ok_dm = hashlib.sha256(dm.encode()).hexdigest() == DECODED_MARKER_SHA256
    results.append(("Decoded marker (Exercise 3)", ok_dm))

    # [3/4] stomped sample identified
    ss = str(sub.get("stomped_sample", "")).strip()
    ok_ss = hashlib.sha256(ss.encode()).hexdigest() == STOMPED_SAMPLE_SHA256
    results.append(("Stomped sample id (Exercise 4)", ok_ss))

    # [4/4] detection artifacts present and contain required atoms
    det = sub.get("detection", {})
    yar = os.path.join(HERE, det.get("yara_rule_file", ""))
    sig = os.path.join(HERE, det.get("sigma_rule_file", ""))
    ok_det = False
    if os.path.exists(yar) and os.path.exists(sig):
        y = _read(yar).lower()
        s = _read(sig).lower()
        yara_ok = ("rule " in y) and ("$" in y) and (
            "document_open" in y or "autoopen" in y or "auto_open" in y or
            "workbook_open" in y) and ("condition" in y)
        sigma_ok = ("winword" in s or "excel" in s or "powerpnt" in s or
                    "office" in s) and (
            "parentimage" in s or "parent_image" in s or "parentprocess" in s) and (
            "powershell" in s or "cmd" in s or "wscript" in s or
            "child" in s or "image" in s)
        ok_det = yara_ok and sigma_ok
        if not yara_ok:
            print("    (YARA rule missing a rule/strings/autoexec-atom/condition)")
        if not sigma_ok:
            print("    (Sigma rule missing Office parent + suspicious child atoms)")
    else:
        print("    (detection files not found: create them under solution/)")
    results.append(("Detection artifacts (Exercise 4b)", ok_det))

    # report
    print()
    score = 0
    for i, (label, ok) in enumerate(results, 1):
        dots = "." * max(2, 38 - len(label))
        print("[%d/4] %s %s %s" % (i, label, dots, "PASS" if ok else "FAIL"))
        score += 1 if ok else 0
    print("Score: %d/4" % score)
    return 0 if score == 4 else 1


def main(argv):
    if len(argv) >= 2 and argv[1] == "scan" and len(argv) >= 3:
        return scan(argv[2])
    if len(argv) >= 2 and argv[1] == "grade":
        return grade()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

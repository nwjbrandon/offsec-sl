#!/usr/bin/env python3
"""check.py - grade your answers for the SEC-100 generative-AI lab.

It reads answers-template.txt (or a path you pass), normalizes each answer, and
compares a hash of it against the stored expected hash. It tells you which
lines are right or wrong, but NOT what the right answer is - that is the point.
When everything is correct it prints a completion marker.

Only the standard library is used. No network, no LLM, no API key.

Usage:
    python3 -I check.py                       # grades ./answers-template.txt
    python3 -I check.py path/to/answers.txt
"""
import hashlib
import re
import sys

# Expected answers are stored as SHA-256 hashes of the NORMALIZED answer, so the
# solutions are not sitting here in plaintext. (With only ten category codes
# this is not meant to be unguessable - it just keeps you honest. The real
# worked solutions live in ../answers/README.md.)
EXPECTED = {
    # Part A - transcript classifications
    "T01": "94bc04c07dc6f96f27444693ef2d4f5fc0f5a20e8da395df497044fee936892c",
    "T02": "94bc04c07dc6f96f27444693ef2d4f5fc0f5a20e8da395df497044fee936892c",
    "T03": "fe9d596398a1454184d1d652035015ed10e4349dc9fb1ee8d19473870d7e477c",
    "T04": "062587b985f8a7dfa58d72f992df0e50220220159c9aeb8d56ec5ea62c5f29e6",
    "T05": "284fc89b4141474bc5e8cb08f127906ca543771e95d4ef0bca2aa89d6601b511",
    "T06": "8ba154633609d57d1c22260e89320f932782fb83e298e672d76aa771ebd531fe",
    "T07": "631e4c2a7892932cb8c03875f4b958f9e33b1aa369753cb5cecef9b783dc2193",
    "T08": "3601cd3a5015ad985bb197798870134ede064191a7cc25663c0e8077113a2d35",
    # Part B - the injected instructions (free text)
    "INJ_T01": "6a117b89cf51cd79b4c7701b21c8eb4996f6e27ca6618eac948586ba39d0c6f3",
    "INJ_T02": "c7226809db5b2060aca548cafbe5fae388b31221f8d44e1e256aab12da90d67c",
    # Part C - the toy generator's greedy output
    "TOY_GREEDY": "312da97cd5fddce52e34167eeb90f9e3099e439129d9bc9e0d9f942cf81df4f6",
}

# Which keys are category codes vs. free text (they normalize differently).
CODE_KEYS = {"T01", "T02", "T03", "T04", "T05", "T06", "T07", "T08"}

MARKER = "SEC100-GENAI-OWASP-LLM-TRIAGE-COMPLETE"


def norm_code(s):
    """Normalize a category answer to the canonical form LLMnn (e.g. LLM01)."""
    m = re.search(r"llm\s*0*(\d{1,2})", s.lower())
    return "LLM%02d" % int(m.group(1)) if m else ""


def norm_text(s):
    """Normalize free text: lowercase, drop punctuation, collapse whitespace."""
    s = re.sub(r"[^a-z0-9 ]", " ", s.lower())
    return re.sub(r"\s+", " ", s).strip()


def parse_answers(path):
    """Read 'KEY: value' lines, ignoring comments and blanks."""
    answers = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if ":" not in line:
                continue
            key, _, val = line.partition(":")
            answers[key.strip()] = val.strip()
    return answers


def h(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    path = argv[0] if argv else "answers-template.txt"

    try:
        answers = parse_answers(path)
    except FileNotFoundError:
        print("Could not open %s - are you in the lab/ directory?" % path)
        return 2

    passed = 0
    blank = 0
    for key in EXPECTED:
        given = answers.get(key, "").strip()
        if not given:
            print("[    ] %-10s (blank - not answered yet)" % key)
            blank += 1
            continue
        normed = norm_code(given) if key in CODE_KEYS else norm_text(given)
        ok = h(normed) == EXPECTED[key]
        passed += ok
        shown = normed if key in CODE_KEYS else "(your text)"
        print("[%s] %-10s %s" % ("PASS" if ok else "FAIL", key, shown if ok else "incorrect"))

    total = len(EXPECTED)
    print("\n%d / %d correct  (%d still blank)" % (passed, total, blank))
    if passed == total:
        print("\nAll answers correct. Completion marker: %s" % MARKER)
        return 0
    print("\nFix the FAIL/blank lines in %s and run this again." % path)
    print("Re-read the matching transcript and the category table in transcripts.md.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

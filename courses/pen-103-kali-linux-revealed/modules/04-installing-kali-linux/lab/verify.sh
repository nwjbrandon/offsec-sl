#!/usr/bin/env bash
# PEN-103 Module 04 - image verification helper
#
# Teaches and runs the two-step integrity+authenticity check from the content:
#   1. SHA-256 checksum  (integrity)       -> was the file altered?
#   2. GPG signature     (authenticity)    -> did Kali produce the checksum list?
#
# This script does NOT download anything and does NOT fetch keys for you - that
# would defeat the out-of-band fingerprint check. You pass it files you already
# have, and it reports PASS/FAIL for each check. It works on a real Kali image
# or on the tiny practice file the lab has you create, so you can rehearse the
# logic without a multi-GB download.
#
# Usage:
#   ./verify.sh --image <file> --sum <file> [--sig <file.gpg>] [--fpr <expected_fingerprint>]
#
#   --image  the .iso (or practice file) to check
#   --sum    the checksum file that lists it (e.g. SHA256SUMS), or a single-line
#            "<hash>  <filename>" file you created for practice
#   --sig    optional detached signature of --sum (e.g. SHA256SUMS.gpg)
#   --fpr    optional expected GPG key fingerprint to compare against (you get
#            this from kali.org, NOT from the download mirror)
#
# Exit code is 0 only if every check that was requested PASSES.

set -u

IMAGE=""; SUMFILE=""; SIGFILE=""; EXPECT_FPR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2;;
    --sum)   SUMFILE="$2"; shift 2;;
    --sig)   SIGFILE="$2"; shift 2;;
    --fpr)   EXPECT_FPR="$2"; shift 2;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "Unknown argument: $1" >&2; exit 2;;
  esac
done

fail=0
pass() { printf '  [PASS] %s\n' "$1"; }
bad()  { printf '  [FAIL] %s\n' "$1"; fail=1; }

echo "== Step 1: checksum (integrity) =="
if [ -z "$IMAGE" ] || [ -z "$SUMFILE" ]; then
  bad "need --image and --sum"
else
  # Compare the image's hash against the entry in the checksum file.
  want=$(grep -E "[[:space:]][*]?$(basename "$IMAGE")\$" "$SUMFILE" | awk '{print $1}' | head -n1)
  got=$(sha256sum "$IMAGE" | awk '{print $1}')
  if [ -z "$want" ]; then
    bad "no line for $(basename "$IMAGE") in $SUMFILE"
  elif [ "$want" = "$got" ]; then
    pass "SHA-256 matches ($got)"
  else
    bad "SHA-256 mismatch: expected $want, got $got"
  fi
fi

echo "== Step 2: signature (authenticity) =="
if [ -z "$SIGFILE" ]; then
  echo "  [skip] no --sig given; checksum alone proves integrity, NOT authenticity"
else
  out=$(gpg --verify "$SIGFILE" "$SUMFILE" 2>&1)
  echo "$out" | sed 's/^/      /'
  if echo "$out" | grep -q "Good signature"; then
    pass "GPG reports Good signature on $SUMFILE"
  else
    bad "GPG did not report a good signature (is Kali's key imported?)"
  fi
  if [ -n "$EXPECT_FPR" ]; then
    norm_expect=$(echo "$EXPECT_FPR" | tr -d ' ' | tr 'a-f' 'A-F')
    if echo "$out" | tr -d ' ' | tr 'a-f' 'A-F' | grep -q "$norm_expect"; then
      pass "signing key fingerprint matches the expected value"
    else
      bad "fingerprint NOT confirmed against expected value - do not trust this image"
    fi
  else
    echo "  [note] pass --fpr <kali.org fingerprint> to confirm the key is really Kali's"
  fi
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "RESULT: all requested checks PASSED"
else
  echo "RESULT: at least one check FAILED - do not boot this image"
fi
exit "$fail"

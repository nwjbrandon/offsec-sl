#!/usr/bin/env bash
# PEN-200 Module 11 - generate the INERT test artifacts for the AV-evasion lab.
#
# Nothing here is malware. Two kinds of file are produced in ./samples:
#
#   1. The EICAR standard antivirus test string. This is a harmless, industry-
#      standard string that every AV vendor agrees to detect so you can verify a
#      scanner works WITHOUT touching real malware. We assemble it from fragments
#      at runtime so this script file itself is not flagged by your host AV, and
#      we write it only into ./samples (scan it inside the containers).
#
#   2. A benign "marker family": small files that share a human-readable marker
#      token. They are plain text/data with no code. You will learn to detect the
#      whole family with ONE rule even though their hashes all differ.
#
# Safe to re-run; it overwrites the samples each time.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p samples rules

echo "[*] Writing the EICAR test file (harmless, standard AV test string)..."
# Assembled from parts on purpose - see header note.
P1='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR'
P2='-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
printf '%s%s' "$P1" "$P2" > samples/eicar.com.txt

echo "[*] Writing a byte-appended EICAR variant (same string, extra trailing bytes)..."
# Identical detectable content, different file hash - used to show hash vs content.
{ printf '%s%s' "$P1" "$P2"; printf '\n; harmless trailing comment %s\n' "$(date +%s)"; } \
  > samples/eicar_appended.txt

echo "[*] Writing the benign marker family (3 members, shared token, different hashes)..."
MARKER='M4RK3R-FAMILY-ALPHA'
printf 'config_version=1\nnote=benign sample, module 11\ntoken=%s\nid=a001\n' "$MARKER" > samples/marker_a.txt
printf '{"kind":"benign-demo","token":"%s","id":"a002","pad":"xxxxxxxx"}\n' "$MARKER"        > samples/marker_b.json
# a tiny binary-ish member: the marker surrounded by non-text bytes
{ printf '\x00\x01\x02GREETINGS '; printf '%s' "$MARKER"; printf ' END\x03\x04\x05\n'; } > samples/marker_c.bin

echo "[*] Writing a base64-wrapped marker (naive 'obfuscation' of marker_a)..."
# The token is no longer present as plain bytes - used to show why a naive
# content rule misses it, and which detection LAYER would still catch it.
base64 < samples/marker_a.txt > samples/marker_a.b64 2>/dev/null || \
  python3 -c "import base64,sys;open('samples/marker_a.b64','wb').write(base64.b64encode(open('samples/marker_a.txt','rb').read()))"

echo "[*] Writing a clean decoy (must NOT match any family rule)..."
printf 'config_version=1\nnote=totally unrelated benign file\ntoken=UNRELATED-TOKEN-ZULU\nid=z999\n' > samples/clean_decoy.txt

echo
echo "[+] Samples written to ./samples:"
ls -l samples
echo
echo "    EICAR files should be DETECTED by ClamAV (that is the point)."
echo "    marker_* files are benign - you will write rules to detect the family."
echo "    clean_decoy.txt must stay a NON-match for your family rules."

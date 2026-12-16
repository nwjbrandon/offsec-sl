# Lab: Data Transformation Fundamentals

Course: SEC-100, Module 07 · Level 100 (Foundational)

## Goal

Recover a set of hidden markers (flags of the form `SEC100{...}`) and values by recognising and
reversing data transformations, exactly as you would when triaging a payload, token, or suspicious
file. You will convert between number bases, decode single and stacked encodings, pull an encoded
value out of a JSON document, verify a file's integrity with a hash, and identify a file by its magic
bytes. Everything runs **entirely offline on your own machine** — no network, no external services.

## Requirements

- Any Linux, macOS, or WSL shell. (Windows PowerShell works too, but the commands below assume a
  POSIX shell.)
- **Python 3** (3.8+). Used for the optional self-checker and the provided toolkit; standard library
  only, nothing to install.
- Handy but optional: `base64`, `xxd`, `file`, `sha256sum`/`shasum`, `jq`. The lab is fully solvable
  with Python alone if any of these are missing.

## Lab layout

All files are in this `lab/` directory:

```
  blobs.txt             encoded blobs for Exercises 2, 3, 4, 6
  data.json             serialized document for Exercise 5
  report.txt            the integrity sample for Exercise 7
  CHECKSUMS.txt         published hashes for report.txt
  mystery.bin           the file for Exercise 8 (extension is deliberately unhelpful)
  toolkit.py            offline encode/decode helper (a tool, not the answers)
  answers-template.txt  copy to answers.txt and fill in
  check.py              verifies your answers without revealing them
```

## Data flow (there is no network)

```
   blobs.txt / data.json / mystery.bin / report.txt
            │  you apply transforms
            ▼
   base64 / xxd / file / sha256sum / python3 / toolkit.py   (all local)
            │  recovered values
            ▼
   answers.txt  ──►  python3 check.py  ──►  PASS / FAIL  (compares SHA-256, no spoilers)
```

## Setup

1. Work from this directory (or copy its files somewhere you own):

   ```
   cd courses/sec-100-cybersecurity-essentials/modules/07-data-transformation-fundamentals/lab
   ```

2. Make your answer sheet:

   ```
   cp answers-template.txt answers.txt
   ```

3. (Optional) Meet the toolkit. It applies exactly one transform per call so you stay in control:

   ```
   python3 toolkit.py --help
   python3 toolkit.py b64e SEC100            # try encoding, to see what it produces
   ```

Record each recovered value in `answers.txt`. You can verify at any time with `python3 check.py`.

## Exercises

Do them in order; each reinforces the last, and the final one combines several skills. No solutions
are given here — work them out from `content.md`. For every exercise, keep a note of the *commands*
you used and *why* each decode step was the right one.

### Exercise 1 — Number bases and a bit of bitwise (easy)

Warm up on the representations themselves, by hand first and then checking with a tool.

- Convert decimal **2026** to hexadecimal (lowercase hex digits, no `0x` prefix).
- Compute **5 XOR 3** and give the result in decimal.

**Success condition:** `answers.txt` keys `ex1_hex_of_2026` and `ex1_xor_5_3` hold the correct
values (the checker accepts upper or lower case for the hex).

### Exercise 2 — A single common encoding (easy)

Open `blobs.txt` and look at the `EX2` value. Identify its encoding scheme from its alphabet and
shape, then decode it to the marker.

**Success condition:** `ex2_flag` = the recovered `SEC100{...}` string (flags are case-sensitive).

### Exercise 3 — Two look-alikes: Base32 and hex (easy-medium)

In `blobs.txt`, the `EX3A` value uses an all-uppercase alphabet with digits only in the 2-7 range and
heavy `=` padding; the `EX3B` value uses only `0-9` and `a-f`. Identify each scheme and decode both.

**Success condition:** `ex3_base32_flag` and `ex3_hex_flag` hold the two recovered markers.

### Exercise 4 — Stacked: percent-encoding over HTML entities (medium)

The `EX4` value in `blobs.txt` has `%XX` sequences. Remove that layer first, then look at what
remains — you will see named sequences like `&amp;`, `&lt;`, `&gt;` that belong to a second scheme.
Peel both to recover the marker. (The marker intentionally contains `&`, `<`, and `>`.)

**Success condition:** `ex4_flag` holds the fully decoded marker, including its punctuation.

### Exercise 5 — Find the value inside a document (medium)

`data.json` is a small JSON log event. Navigate to the nested field that holds the finding, extract
its value, recognise its encoding, and decode it.

**Success condition:** `ex5_flag` holds the decoded marker from the nested field.

### Exercise 6 — The onion (medium-hard)

The `EX6` value in `blobs.txt` has three stacked layers. From the outside in they are **Base64, then
hex, then percent-encoding**. Peel one layer at a time, checking the shape of the data after each
step, until you reach readable text. Decoding in the wrong order yields garbage — that is a signal,
not a dead end.

**Success condition:** `ex6_flag` holds the marker recovered after all three layers are removed.

### Exercise 7 — Integrity by hashing (medium)

Compute the **SHA-256** digest of `report.txt` and compare it to the value published in
`CHECKSUMS.txt`. Confirm they match (your copy is intact). Then, to see the avalanche effect for
yourself, copy the file, change a single character in the copy, and re-hash it — observe how
different the digest becomes. (Do **not** modify the original `report.txt`; the checker expects its
hash.)

**Success condition:** `ex7_sha256` holds the SHA-256 digest of the original `report.txt`, and it
equals the published SHA-256 in `CHECKSUMS.txt`.

### Exercise 8 — Trust the bytes, not the name (hard / combines skills)

`mystery.bin` has an unhelpful extension. Determine its **true file type** from its magic bytes:
inspect the first several bytes as hex and reason about the signature (or let a magic-based tool
tell you, then confirm by eye). Give the type as a short lowercase word (the format's common name,
e.g. `png`, `pdf`, `gif`, `zip`).

**Success condition:** `ex8_filetype` holds the correct type, and you can state in your notes which
specific leading bytes identify it.

### Verify everything

```
python3 check.py
```

**Overall success condition:** `check.py` reports `10/10` and `ALL CHECKS PASSED`.

## Teardown

This lab creates nothing outside this directory and touches no network, so cleanup is minimal:

1. Remove the files you created while working:

   ```
   rm -f answers.txt report_tampered.txt      # plus any scratch copies you made
   ```

2. Leave the provided files (`blobs.txt`, `data.json`, `report.txt`, `CHECKSUMS.txt`,
   `mystery.bin`, `toolkit.py`, `check.py`, `answers-template.txt`) in place so the lab can be
   repeated or reset. Nothing else needs undoing.

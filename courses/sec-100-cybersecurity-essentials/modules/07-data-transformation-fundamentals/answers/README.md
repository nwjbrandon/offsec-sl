# Answers: Data Transformation Fundamentals

Course: SEC-100, Module 07 · Level 100 (Foundational)

Full worked solutions for the lab. Commands assume you are in the module's `lab/` directory. Each
exercise shows the reasoning, the commands, and the expected output. A self-check quiz is at the end.

> The lab's `check.py` verifies answers by comparing SHA-256 digests, so it never prints the flags.
> The actual recovered values are written out below for your reference after you have attempted the
> lab.

The completed answer sheet (`answers.txt`) looks like this:

```
ex1_hex_of_2026 = 7ea
ex1_xor_5_3 = 6
ex2_flag = SEC100{base64_turns_bytes_into_text}
ex3_base32_flag = SEC100{base32_uses_thirty_two_symbols}
ex3_hex_flag = SEC100{hex_is_base_sixteen}
ex4_flag = SEC100{percent_&_entities_<decoded>}
ex5_flag = SEC100{nested_fields_can_hide_data}
ex6_flag = SEC100{peeled_the_whole_onion}
ex7_sha256 = 87aeeef2de6fb670c23cd5c42ec689b3a5f17ca6aeae4424fb1f2716738f000d
ex8_filetype = png
```

## Exercise 1 — Number bases and bitwise

**Hex of 2026.** By hand, repeated division by 16:

```
2026 / 16 = 126 r 10 (A)
 126 / 16 =   7 r 14 (E)
   7 / 16 =   0 r  7 (7)
read remainders bottom-up -> 7EA
```

Check with tools:

```
printf '%x\n' 2026
# 7ea
python3 -c "print(format(2026, 'x'))"
# 7ea
```

**5 XOR 3.** In binary `101 ^ 011 = 110` = decimal 6:

```
python3 -c "print(5 ^ 3)"
# 6
```

Answers: `ex1_hex_of_2026 = 7ea`, `ex1_xor_5_3 = 6`.

## Exercise 2 — A single common encoding

The `EX2` blob is `U0VDMTAwe2Jhc2U2NF90dXJuc19ieXRlc19pbnRvX3RleHR9`. Clues that it is **Base64**:
mixed upper/lowercase letters and digits, length a multiple of 4, no characters outside the Base64
alphabet. Decode:

```
grep EX2 blobs.txt
echo -n "U0VDMTAwe2Jhc2U2NF90dXJuc19ieXRlc19pbnRvX3RleHR9" | base64 -d
# SEC100{base64_turns_bytes_into_text}

# or with the toolkit:
python3 toolkit.py b64d U0VDMTAwe2Jhc2U2NF90dXJuc19ieXRlc19pbnRvX3RleHR9
# SEC100{base64_turns_bytes_into_text}
```

Answer: `ex2_flag = SEC100{base64_turns_bytes_into_text}`.

## Exercise 3 — Base32 and hex

**EX3A** `KNCUGMJQGB5WEYLTMUZTEX3VONSXGX3UNBUXE5DZL52HO327ON4W2YTPNRZX2===` is all uppercase with digits
only in the 2-7 range and `===` padding → **Base32**, not Base64:

```
python3 toolkit.py b32d KNCUGMJQGB5WEYLTMUZTEX3VONSXGX3UNBUXE5DZL52HO327ON4W2YTPNRZX2===
# SEC100{base32_uses_thirty_two_symbols}
```

(If you reach for the `base32` CLI, note it is not installed everywhere; Python's `base64.b32decode`
always works.)

**EX3B** `5345433130307b6865785f69735f626173655f7369787465656e7d` uses only `0-9` and `a-f`, two
characters per byte → **hex**:

```
echo -n "5345433130307b6865785f69735f626173655f7369787465656e7d" | xxd -r -p
# SEC100{hex_is_base_sixteen}
python3 toolkit.py hexd 5345433130307b6865785f69735f626173655f7369787465656e7d
# SEC100{hex_is_base_sixteen}
```

Answers: `ex3_base32_flag = SEC100{base32_uses_thirty_two_symbols}`,
`ex3_hex_flag = SEC100{hex_is_base_sixteen}`.

## Exercise 4 — Percent-encoding over HTML entities

`EX4` is `SEC100%7Bpercent_%26amp%3B_entities_%26lt%3Bdecoded%26gt%3B%7D`. The `%XX` sequences mark
**percent/URL-encoding** as the outer layer. Remove it first:

```
python3 toolkit.py urld 'SEC100%7Bpercent_%26amp%3B_entities_%26lt%3Bdecoded%26gt%3B%7D'
# SEC100{percent_&amp;_entities_&lt;decoded&gt;}
```

Now `&amp;`, `&lt;`, `&gt;` reveal a second layer, **HTML entities**. Peel that:

```
python3 toolkit.py urld 'SEC100%7Bpercent_%26amp%3B_entities_%26lt%3Bdecoded%26gt%3B%7D' \
  | python3 toolkit.py htmld
# SEC100{percent_&_entities_<decoded>}
```

The order matters: percent-decoding first turns `%26amp%3B` into `&amp;`, which HTML-unescaping then
turns into `&`. Answer: `ex4_flag = SEC100{percent_&_entities_<decoded>}`.

## Exercise 5 — Value inside a JSON document

`data.json` nests the finding at `.meta.payload`. Pull it, then recognise it as Base64 and decode:

```
python3 -c "import json; print(json.load(open('data.json'))['meta']['payload'])"
# U0VDMTAwe25lc3RlZF9maWVsZHNfY2FuX2hpZGVfZGF0YX0=
# (jq -r '.meta.payload' data.json  gives the same if jq is installed)

python3 -c "import json; print(json.load(open('data.json'))['meta']['payload'])" \
  | python3 toolkit.py b64d
# SEC100{nested_fields_can_hide_data}
```

The `note` field ("value below is base64 of the finding") is a hint, but the trailing `=` and the
alphabet already identify Base64. Answer: `ex5_flag = SEC100{nested_fields_can_hide_data}`.

## Exercise 6 — The onion

`EX6` =
`NTM0NTQzMzEzMDMwMjUzNzQyNzA2NTY1NmM2NTY0NWY3NDY4NjU1Zjc3Njg2ZjZjNjU1ZjZmNmU2OTZmNmUyNTM3NDQ=`.
It ends in `=` and uses the Base64 alphabet → outer layer is **Base64**. Peel it:

```
python3 toolkit.py b64d 'NTM0NTQzMzEzMDMwMjUzNzQyNzA2NTY1NmM2NTY0NWY3NDY4NjU1Zjc3Njg2ZjZjNjU1ZjZmNmU2OTZmNmUyNTM3NDQ='
# 5345433130302537427065656c65645f7468655f77686f6c655f6f6e696f6e253744
```

That output is only `0-9a-f` → next layer is **hex**. Peel it:

```
python3 toolkit.py b64d 'NTM0...NDQ=' | python3 toolkit.py hexd
# SEC100%7Bpeeled_the_whole_onion%7D
```

Now the `%7B` / `%7D` reveal the innermost layer, **percent-encoding**. Peel it:

```
python3 toolkit.py b64d 'NTM0...NDQ=' | python3 toolkit.py hexd | python3 toolkit.py urld
# SEC100{peeled_the_whole_onion}
```

Equivalent one-liner with core utilities:

```
echo -n 'NTM0...NDQ=' | base64 -d | xxd -r -p \
  | python3 -c "import sys,urllib.parse as u; print(u.unquote(sys.stdin.read()))"
```

The method generalises: identify the outermost scheme by its character set, peel exactly one layer,
look again. Answer: `ex6_flag = SEC100{peeled_the_whole_onion}`.

## Exercise 7 — Integrity by hashing

Compute the SHA-256 of `report.txt` and compare with `CHECKSUMS.txt`:

```
sha256sum report.txt          # Linux
# 87aeeef2de6fb670c23cd5c42ec689b3a5f17ca6aeae4424fb1f2716738f000d  report.txt
shasum -a 256 report.txt      # macOS equivalent
python3 -c "import hashlib; print(hashlib.sha256(open('report.txt','rb').read()).hexdigest())"
# 87aeeef2de6fb670c23cd5c42ec689b3a5f17ca6aeae4424fb1f2716738f000d

grep SHA-256 CHECKSUMS.txt
# SHA-256  87aeeef2de6fb670c23cd5c42ec689b3a5f17ca6aeae4424fb1f2716738f000d  report.txt
```

The digests match → the file is intact. Demonstrate the avalanche effect on a copy (never the
original):

```
cp report.txt report_tampered.txt
printf 'x' >> report_tampered.txt            # change one byte
sha256sum report_tampered.txt
# a completely different 64-hex digest -- one byte changed, the whole fingerprint changed
rm report_tampered.txt
```

Answer: `ex7_sha256 = 87aeeef2de6fb670c23cd5c42ec689b3a5f17ca6aeae4424fb1f2716738f000d`.

## Exercise 8 — File type from magic bytes

`mystery.bin`'s extension is meaningless; look at the first bytes:

```
xxd -l 16 mystery.bin
# 00000000: 8950 4e47 0d0a 1a0a 0000 000d 4948 4452  .PNG........IHDR
python3 -c "print(open('mystery.bin','rb').read(8).hex())"
# 89504e470d0a1a0a

file mystery.bin
# mystery.bin: PNG image data, 1 x 1, 8-bit/color RGB, non-interlaced
```

The leading bytes `89 50 4E 47 0D 0A 1A 0A` are the **PNG signature** (`\x89PNG\r\n\x1a\n`); you can
even read `.PNG` and the `IHDR` chunk name in the ASCII column. The file is a PNG image regardless of
its `.bin` name. Answer: `ex8_filetype = png`.

## Verifying

```
python3 check.py
# [PASS] ex1_hex_of_2026 ... [PASS] ex8_filetype
# Score: 10/10
# Result: ALL CHECKS PASSED -- lab complete.
```

## Dead ends worth knowing

- **Trying `base64 -d` on the hex or Base32 blobs.** It either errors or produces binary garbage —
  a reminder to check the alphabet before choosing a decoder.
- **Peeling the onion in the wrong order** (e.g. URL-decoding first). URL-decoding a Base64 string
  changes nothing, so you waste a step; hex-decoding it fails because of the non-hex characters. Let
  the character set at each step tell you which decoder is next.
- **Editing `report.txt` in place** for Exercise 7. Its hash then no longer matches the published
  value and the checker fails. Always tamper with a *copy*.
- **Trusting `file` blindly on a renamed script.** `file` is magic-based and usually right, but always
  glance at the bytes yourself so you understand *why* it decided what it did.

## Self-check quiz

1. You find the string `U0VDMTAw` in a log. Which encoding is it, and does finding it mean the data
   was encrypted?
2. What is the single most reliable way to tell Base32 from Base64 by eye?
3. Convert `0x2C` to decimal and to binary.
4. Why does a Base64 string's length tend to be a multiple of four, and what are the `=` characters
   for?
5. Give the one-sentence difference between encoding, encryption, and hashing.
6. A file is named `photo.jpg` but `file` reports it as a Windows executable. Which do you trust, and
   why?
7. Two files produce the same SHA-256 digest. What does that tell you about their contents?
8. In UTF-8, why can a 5-character string occupy more than 5 bytes?
9. You URL-decode a parameter and see `&lt;script&gt;`. What encoding is still present, and what does
   it decode to?
10. Why is "we Base64-encoded the API keys so attackers can't read them" a false sense of security?

### Answers

1. **Base64** (mixed-case alphanumerics, length a multiple of 4). No — Base64 is an encoding, not
   encryption; anyone can decode it with no key, so it provides no confidentiality. (`U0VDMTAw`
   decodes to `SEC100`.)
2. The **alphabet**: Base32 is uppercase `A-Z` plus digits `2-7` only, usually with lots of `=`
   padding; Base64 is mixed case and can contain `+` and `/`.
3. `0x2C` = 2×16 + 12 = **44** decimal = **0b00101100**.
4. Base64 packs 3 input bytes into 4 output characters, so output comes in groups of four; `=` is
   **padding** added when the final group has fewer than 3 input bytes, so the length stays a
   multiple of 4.
5. **Encoding** is reversible by anyone with no key (for transport/representation); **encryption**
   is reversible only with a key (for confidentiality); **hashing** is one-way and keyless (for
   integrity/identity).
6. Trust **`file`** / the magic bytes. The extension is just part of the name and is trivially
   changed; the magic bytes reflect the actual format and here reveal a disguised executable.
7. For a good hash, it means the files are (to overwhelming probability) **byte-for-byte identical** —
   the hash is their fingerprint. (A deliberate *collision* is the rare exception and is itself a
   finding; it is also why MD5/SHA-1 are unfit for security use — see module 15.)
8. UTF-8 stores code points above 127 using **2-4 bytes each**, so any non-ASCII character (`é`, `€`,
   an emoji) adds extra bytes beyond one-per-character.
9. **HTML entities** remain; `&lt;script&gt;` decodes to `<script>`. (Seeing it is a classic sign of
   layered encoding around a web payload.)
10. Because Base64 is **encoding, not encryption** — it needs no key and anyone can reverse it in one
    command. The keys are effectively in plaintext; the encoding only hides them from a casual
    glance. Confidentiality requires encryption plus proper key management.

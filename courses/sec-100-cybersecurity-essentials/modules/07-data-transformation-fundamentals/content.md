# Data Transformation Fundamentals

Course: SEC-100, Module 07 · Level 100 (Foundational)

Security work is, more than anything, the work of reading data that was not written to be read by
you. A captured web request, a log line, a session token, a suspicious file, a chunk of malware
configuration — they rarely arrive as plain English. They arrive encoded, packed, serialized, or
fingerprinted. Before you can analyse something you almost always have to *transform* it back into a
shape a human can understand. This module teaches the handful of transformations you will use every
single day: how numbers are written in different bases, how text becomes bytes, the common encoding
schemes (Base64, Base32, hex, URL/percent, HTML entities), the everyday data formats (JSON, XML,
CSV, YAML), and how hashing gives you a fingerprint for integrity.

A theme runs through all of it, and it is important enough to state up front: **encoding is not
encryption, and neither is hashing.** Confusing them is one of the most common beginner mistakes in
security, and it leads to real incidents. We will keep coming back to the difference.

This is a hands-on, introductory module. It does not teach Linux (module 05), scripting depth
(Python is module 08), or the mathematics of cryptography (module 15) — when a transformation shades
into real cryptography we will point you there rather than go deep.

## Learning objectives

By the end of this module you should be able to:

1. Convert whole numbers between binary, decimal, and hexadecimal by hand and with tools, and apply
   the basic bitwise operations (AND, OR, XOR, shifts).
2. Explain how characters become bytes through ASCII and Unicode/UTF-8, and why "text" is really
   bytes plus an encoding.
3. Recognise and decode the common data-representation schemes — Base64, Base32, hex, URL/percent,
   HTML entities — and distinguish them from encryption and from hashing.
4. Read and write the everyday serialization formats (JSON, XML, CSV, YAML) at a working level.
5. Compute and verify a file hash (MD5, SHA-256) and use it as an integrity check and an identifier.
6. Identify a file's true type from its magic bytes rather than trusting its extension.

## Background

### Everything is bytes

At the lowest level a computer stores only **bits** — 0s and 1s. Eight bits make a **byte**, which
can hold one of 256 values (0 to 255). Every file, packet, password, and emoji on your screen is, in
the end, a sequence of bytes. The reason we see text, images, and numbers instead of raw bytes is
that software *interprets* those bytes according to some agreed rule. A "data transformation" is
just changing which rule, or which representation, we are using — without changing the underlying
information.

```
   information            representation A            representation B
   "the letter A"   <-->   byte 0x41 (hex)      <-->   65 (decimal)  <-->  01000001 (binary)
                           ^ same byte, three different ways of writing the same value
```

### Number bases

A **base** (or radix) is how many distinct symbols a number system uses before it has to add another
column. Humans use base 10 (decimal: symbols 0-9). Computers are built on base 2 (binary: 0-1).
Because long binary strings are painful to read, we usually write bytes in base 16 (hexadecimal:
0-9 then a-f), where each hex digit maps to exactly four bits (a "nibble") and each byte is exactly
two hex digits.

```
   binary   0100 0001
            └─┬─┘ └─┬─┘
              4     1          each nibble -> one hex digit
   hex        4     1   =  0x41
   decimal  (4*16) + (1*1)  =  65
```

Converting decimal to another base is repeated division; converting back is multiply-and-add.
Decimal 2026 to hex:

```
   2026 / 16 = 126 remainder 10 (0xA)   <- least significant digit
    126 / 16 =   7 remainder 14 (0xE)
      7 / 16 =   0 remainder  7 (0x7)   <- most significant digit
   read the remainders bottom-to-top:  0x7EA
   check: 7*256 + 14*16 + 10 = 1792 + 224 + 10 = 2026  ✓
```

You rarely do this by hand on the job, but doing it a few times makes the tools make sense. Prefixes
tell you the base at a glance: `0x` means hex (`0x7EA`), `0b` means binary (`0b11111101010`), and a
plain number is decimal.

### Bitwise operations

Sometimes you work on the individual bits of a value — reading a permission mask, a TCP flag field,
or a simple XOR "obfuscation" in malware. The core operations compare two values bit by bit:

```
          A = 1010 1100  (0xAC)
          B = 0011 1111  (0x3F)
   AND  A&B = 0010 1100  (0x2C)   bit set only where BOTH are 1  (used to mask/keep bits)
   OR   A|B = 1011 1111  (0xBF)   bit set where EITHER is 1       (used to set bits)
   XOR  A^B = 1001 0011  (0x93)   bit set where they DIFFER       (toggles; reversible)
```

XOR matters in security because it is reversible: `X ^ K ^ K == X`. Malware often "encrypts" strings
by XORing them with a single repeating byte. That is not real encryption — it is trivially undone the
moment you know or guess the key byte — but you will see it constantly, so recognise it. Shifts move
bits left (`<<`, multiply by powers of two) or right (`>>`, divide).

### From characters to bytes: ASCII and Unicode

Text is bytes plus a rule for mapping bytes to characters. The oldest common rule is **ASCII**: it
assigns the numbers 0-127 to English letters, digits, punctuation, and control codes. `A` is 65
(`0x41`), `a` is 97 (`0x61`), `0` (the digit) is 48 (`0x30`), space is 32 (`0x20`). ASCII only covers
128 characters, which is nowhere near enough for the world's writing systems and emoji.

**Unicode** fixes the coverage problem: it is a giant catalogue that assigns every character a number
called a *code point* (written like `U+0041` for `A`). Unicode is the catalogue; it does not by
itself say how to store those numbers as bytes. That job belongs to an **encoding**, and the
dominant one is **UTF-8**. UTF-8 is clever: code points 0-127 are stored as a single byte identical
to ASCII (so plain English text is valid UTF-8 unchanged), while higher code points use two to four
bytes. This is why `é` or `€` can take more than one byte, and why mis-handling an encoding turns
text into "mojibake" like `Ã©`.

Key takeaway for analysis: when a tool shows you garbage, ask *which encoding is it assuming?* The
bytes may be fine; the interpretation may be wrong.

### Encoding vs encryption vs hashing — the central distinction

These three transform data but answer completely different needs. Mixing them up is a classic error.

```
                 reversible?          needs a key/secret?     goal
   ENCODING      yes, by anyone       no                      make data safe to TRANSPORT/STORE
   ENCRYPTION    yes, with the key    yes                     make data CONFIDENTIAL
   HASHING       no (one-way)         no (keyless)            make a fixed-size FINGERPRINT
```

- **Encoding** (Base64, hex, URL-encoding, HTML entities) rearranges data into a restricted set of
  characters so it survives a channel that cannot carry raw bytes — e.g. putting binary into an email
  body, or special characters into a URL. Anyone can reverse it. There is no secret involved. **It
  provides zero confidentiality.** If you Base64 a password you have not protected it at all; you
  have merely made it slightly less obvious to the naked eye. This is *obfuscation*, not security.
- **Encryption** uses a key and an algorithm to make data unreadable to anyone without the key. Only
  encryption provides confidentiality. (That is module 15's subject.)
- **Hashing** runs data through a one-way function to produce a fixed-length digest. You cannot
  recover the input from the digest. Its job is integrity and identity, not secrecy.

A quick field test: *Could I reverse this with public knowledge and no secret?* If yes, it is an
encoding — treat it as plaintext. If it needs a key, it is encryption. If it is a one-way
fingerprint, it is a hash.

### Hashing for integrity and identity

A **hash function** (MD5, SHA-1, the SHA-2 family such as SHA-256) maps any input to a fixed-size
digest. Two useful properties: the same input always produces the same digest (so it is a reliable
fingerprint), and changing even one bit of the input changes the digest completely (the *avalanche
effect*). This makes hashes ideal for:

- **Integrity** — publish a file's SHA-256 so downloaders can confirm their copy was not corrupted or
  tampered with.
- **Identity** — malware analysts and threat-intel feeds refer to a sample by its hash so everyone
  knows they mean the exact same bytes (module 27 uses this heavily).

For security *use* — storing passwords, signing data — the choice of algorithm and extra steps (salt,
slow hashes) matter enormously, and MD5 and SHA-1 are broken for those purposes. That is crypto depth
and belongs to module 15. In this module we use hashes only as integrity checks and identifiers,
where even MD5 is still commonly seen (though SHA-256 is the modern default).

### Serialization formats

**Serialization** is turning an in-memory structure (a list, a record, nested objects) into a flat
stream of text or bytes you can store or send, and back again. You will read these constantly in
configs, APIs, and logs:

- **JSON** — the lingua franca of web APIs. Objects `{ }`, arrays `[ ]`, strings, numbers, booleans,
  `null`. Human-readable, strict syntax. A JSON field very often *contains* an encoded value
  (e.g. a Base64 blob), which is where this module's skills combine.
- **XML** — older, verbose, tag-based (`<user>bob</user>`). Still everywhere in enterprise and SAML.
- **CSV** — rows of comma-separated values; the universal format for tabular data and log exports.
- **YAML** — indentation-based, human-friendly; common for config files (CI pipelines, Kubernetes).

You do not need to master all four now; you need to recognise them on sight and extract a value from
each.

### Why security practitioners transform data all day

- **Analysing payloads.** Web attacks hide inside URL-encoded and Base64 parameters; recognising and
  decoding them is step one of understanding an exploit (modules 19, 36).
- **Reading tokens.** A JWT is three Base64url parts separated by dots — decode the first two and you
  can read the claims (no key needed, because that part is only encoded, not encrypted).
- **Triage in logs and SOC work.** Attackers Base64-encode PowerShell commands (`-EncodedCommand`),
  so SOC analysts routinely decode log fields to see what actually ran (modules 24-25).
- **Defeating obfuscation.** Malware stacks encodings to hide strings and config; peeling the layers
  reveals URLs, keys, and behaviour (module 27).
- **Identifying files.** An uploaded `.jpg` that is really an executable is obvious from its magic
  bytes, not its name.

## Technique walkthroughs

Each technique shows the idea, a by-hand example, and the common tools. Try every command yourself.

### 1. Converting between bases

By hand: use the repeated-division method above. With tools:

```
# Python interactive -- the most flexible calculator
python3 -c "print(hex(2026), bin(2026))"        # 0x7ea 0b11111101010
python3 -c "print(int('7ea', 16), int('11111101010', 2))"   # 2026 2026

# bash arithmetic and printf
echo $((16#7EA))          # 2026   (interpret 7EA as base 16)
printf '%x\n' 2026        # 7ea    (print 2026 as hex)
printf '%d\n' 0x7EA       # 2026
```

Expected result: all three representations describe the same value, 2026.

### 2. Bitwise math

```
python3 -c "print(hex(0xAC & 0x3F))"   # 0x2c  (AND / mask)
python3 -c "print(hex(0xAC | 0x3F))"   # 0xbf  (OR)
python3 -c "print(5 ^ 3)"              # 6     (XOR)
python3 -c "print(0x41 ^ 0x20)"        # 97 -> flips ASCII 'A'(65) to 'a'(97): case bit
```

The last line is a neat demonstration: bit `0x20` is the ASCII case bit, so XORing a letter with it
flips its case. That is the kind of bit-level trick that shows up in simple obfuscation.

### 3. Hex and ASCII, both directions

Every byte is two hex digits; `xxd` shows you both the hex and the ASCII interpretation side by side.

```
echo -n "A" | xxd            # 00000000: 41                    A
echo -n "SEC100" | xxd -p    # 534543313030          (-p = plain hex, no formatting)
echo -n "534543313030" | xxd -r -p   # SEC100        (-r = reverse: hex back to bytes)

python3 -c "print(b'SEC100'.hex())"                    # 534543313030
python3 -c "print(bytes.fromhex('534543313030'))"      # b'SEC100'
```

`xxd` with no `-p` is your go-to for staring at an unknown file: the right-hand column often reveals
readable strings hiding in binary.

### 4. Base64 and Base32

**Base64** packs 3 bytes (24 bits) into 4 printable characters drawn from `A-Z a-z 0-9 + /`, padding
the end with `=`. That 4-chars-per-3-bytes ratio is why Base64 output is about 33% larger than the
input, and why its length is usually a multiple of 4. Tell-tale signs: mixed upper/lowercase, maybe
`+` or `/`, and trailing `=` or `==`.

```
echo -n "SEC100" | base64                       # U0VDMTAw
echo -n "U0VDMTAw" | base64 -d                   # SEC100
python3 -c "import base64; print(base64.b64encode(b'SEC100').decode())"   # U0VDMTAw
python3 -c "import base64; print(base64.b64decode('U0VDMTAw').decode())"  # SEC100
```

**Base32** uses a smaller 32-symbol alphabet — uppercase `A-Z` and digits `2-7` only — and pads
heavily with `=`. If a blob is ALL CAPS with digits only in the 2-7 range and lots of `=`, suspect
Base32, not Base64.

```
python3 -c "import base64; print(base64.b32encode(b'SEC100').decode())"   # KNCUGMJQ
python3 -c "import base64; print(base64.b32decode('KNCUGMJQ').decode())"  # SEC100
```

Note the word *Base64url*: a URL-safe variant that swaps `+` `/` for `-` `_`. JWTs use it.

### 5. URL (percent) encoding and HTML entities

**URL/percent-encoding** replaces characters that are unsafe in a URL with `%` followed by the byte's
hex value: space becomes `%20`, `{` becomes `%7B`, `&` becomes `%26`. **HTML entities** protect
characters that have meaning in HTML: `&` becomes `&amp;`, `<` becomes `&lt;`, `>` becomes `&gt;`.
You meet both all the time in web traffic, and sometimes stacked on top of each other.

```
python3 -c "import urllib.parse as u; print(u.quote('a b&c'))"    # a%20b%26c
python3 -c "import urllib.parse as u; print(u.unquote('a%20b%26c'))"  # a b&c
python3 -c "import html; print(html.unescape('a &amp; b &lt;c&gt;'))"  # a & b <c>
```

### 6. Peeling stacked encodings (the "onion")

Real obfuscation layers encodings. The method is always the same: **identify the outermost layer by
its shape, decode exactly that one layer, then look again.** Repeat until you get readable text.
Decode in the *reverse* order of how it was applied. For a blob that was Base64, then hex, then
percent-encoded (outermost), you peel Base64 off first, then hex, then percent:

```
BLOB='NTM0NTQzMzEzMDMw...'          # (shortened)
echo -n "$BLOB" | base64 -d | xxd -r -p | python3 -c "import sys,urllib.parse as u; print(u.unquote(sys.stdin.read()))"
```

If a decode step produces more garbage instead of a recognisable next layer, you guessed the wrong
scheme — back up and try another. Looking at the character set is your best clue at each step.

### 7. Extracting a value from a serialized format

```
# JSON -- pull one nested field with Python (or the jq tool if installed)
python3 -c "import json; print(json.load(open('data.json'))['meta']['payload'])"
jq -r '.meta.payload' data.json       # same result if jq is available

# CSV -- read columns
python3 -c "import csv; [print(r) for r in csv.reader(open('data.csv'))]"
```

A frequent one-two punch: pull a field out of JSON, discover it is Base64, and decode it.

### 8. Hashing a file for integrity

```
sha256sum report.txt           # Linux:  <64-hex-digits>  report.txt
shasum -a 256 report.txt       # macOS equivalent
md5sum report.txt              # MD5 (shorter, legacy)

python3 -c "import hashlib; print(hashlib.sha256(open('report.txt','rb').read()).hexdigest())"
```

Compare the digest you compute against a published one. Equal digests = same bytes. Change one
character in the file and the digest changes completely — try it and see.

### 9. Identifying a file by its magic bytes

The first few bytes of most file formats are a fixed signature (a "magic number"), independent of the
file's name or extension. A PNG always starts with `89 50 4E 47` (`.PNG`), a PDF with `25 50 44 46`
(`%PDF`), a ZIP with `50 4B` (`PK`), a GIF with `47 49 46 38` (`GIF8`).

```
file mystery.bin               # uses magic bytes: e.g. "PNG image data, 1 x 1, ..."
xxd -l 16 mystery.bin          # look at the first 16 bytes yourself
python3 -c "print(open('mystery.bin','rb').read(8).hex())"   # 89504e470d0a1a0a -> PNG
```

The lesson: **never trust the extension.** Attackers rename files to disguise them; the magic bytes
tell the truth.

## Tools reference

| Tool | What it does | One-line example |
|------|--------------|------------------|
| `base64` | Base64 encode/decode | `echo -n hi \| base64` / `base64 -d` |
| `xxd` | hex dump; hex <-> bytes | `xxd file` · `xxd -p` · `xxd -r -p` |
| `od` | octal/hex dump (always present) | `od -A x -t x1z file` |
| `file` | identify type by magic bytes | `file mystery.bin` |
| `sha256sum` / `shasum -a 256` | SHA-256 digest | `sha256sum report.txt` |
| `md5sum` / `md5` | MD5 digest (legacy) | `md5sum report.txt` |
| `jq` | query/pretty-print JSON | `jq -r '.meta.payload' data.json` |
| `python3` | universal Swiss-army knife | `python3 -c "import base64; ..."` |
| `openssl` | hashing/encoding from the crypto toolkit | `openssl dgst -sha256 report.txt` · `openssl base64 -d` |
| CyberChef | browser "recipe" tool for stacked transforms | run it locally (offline build); drag ops into a recipe |

Python's standard library is the most reliable cross-platform option: `base64`, `binascii`,
`urllib.parse`, `html`, `json`, `csv`, and `hashlib` cover everything in this module with no installs.
CyberChef is excellent for experimenting with layered encodings visually — download and run it
locally rather than pasting sensitive data into a hosted copy.

## Common pitfalls

- **Calling encoding "encryption."** Base64 is not a cipher. Saying data is "encrypted in Base64" in
  a report is wrong and embarrassing. If no key is involved, it is encoding.
- **Base64 vs Base32 vs hex confusion.** Check the alphabet: hex is `0-9a-f` only; Base32 is uppercase
  `A-Z` + `2-7` with heavy `=` padding; Base64 is mixed case with possible `+ /` and light `=`.
- **Forgetting padding.** Base64 length should be a multiple of 4; strip or add `=` if a blob was
  truncated. Tools sometimes need the padding restored.
- **Byte vs character count.** In UTF-8 one character can be several bytes, so string length and byte
  length differ. This matters when a hash or an offset is computed over bytes.
- **Trusting the file extension.** `invoice.pdf` can be an executable. Always check magic bytes.
- **Wrong decode order on stacked encodings.** Peel from the outside in; if a step yields garbage, you
  picked the wrong scheme for that layer.
- **Assuming MD5/SHA mean "secure."** For integrity and identity they are fine here; for passwords or
  signatures they are not — see module 15.
- **Pasting sensitive data into online decoders.** You may be leaking it to a third party. Decode
  locally.

## Detection and mitigation

This is a foundational, non-offensive module, but the skills sit on both sides of the line:

- **For defenders — decode before you judge.** Detection rules that match only on literal strings are
  defeated by encoding. Mature SOC tooling normalises/decodes fields (URL-decode, Base64-decode) before
  matching, because attackers encode payloads precisely to slip past naive signatures (modules 21,
  24). When you see a long Base64 or heavily percent-encoded value in a log, decode it as part of
  triage — it is often the most informative thing in the event.
- **Integrity controls.** Publishing and checking SHA-256 digests (and signatures, in module 15) is
  how you detect tampering of downloads, backups, and evidence. Chain-of-custody in incident response
  relies on hashing the bytes.
- **Do not rely on encoding or obfuscation as a security control.** Because any encoding is reversible
  by anyone, "hiding" secrets by Base64-ing them, or security-by-obscurity more generally, provides no
  real protection. Protect confidentiality with encryption and access control; protect integrity with
  hashing and signatures. Encoding is for transport and representation only.

## Key takeaways

- All data is bytes; a transformation changes the *representation*, not the information. Binary, hex,
  and decimal are three ways to write the same values, and each hex digit is exactly four bits.
- Text is bytes plus an encoding. ASCII covers 0-127; Unicode catalogues every character and UTF-8 is
  the dominant way to store those code points, backwards-compatible with ASCII.
- Encoding, encryption, and hashing are different. Encoding is reversible by anyone and gives **no**
  confidentiality; encryption needs a key and gives confidentiality; hashing is a one-way fingerprint
  for integrity and identity.
- Recognise schemes by their alphabet and shape: hex (`0-9a-f`), Base64 (mixed case, `+/`, `=`),
  Base32 (caps + `2-7`, `=`), URL (`%XX`), HTML entities (`&name;`). Peel stacked encodings one layer
  at a time, outside in.
- JSON/XML/CSV/YAML are serialization formats you must recognise and extract values from; encoded
  blobs frequently live *inside* their fields.
- Verify files with a hash; identify files by their magic bytes, never their extension.
- **Encoding is not security.** Obfuscation only raises effort slightly; it never protects secrets.

## Further reading

Public references only:

- IETF RFC 4648, *The Base16, Base32, and Base64 Data Encodings* —
  https://www.rfc-editor.org/rfc/rfc4648
- IETF RFC 3986, *Uniform Resource Identifier (URI): Generic Syntax* (percent-encoding), §2 —
  https://www.rfc-editor.org/rfc/rfc3986
- The Unicode Consortium, *What is Unicode?* — https://home.unicode.org/basic-info/faq/
- IETF RFC 3629, *UTF-8, a transformation format of ISO 10646* —
  https://www.rfc-editor.org/rfc/rfc3629
- IETF RFC 8259, *The JavaScript Object Notation (JSON) Data Interchange Format* —
  https://www.rfc-editor.org/rfc/rfc8259
- NIST FIPS 180-4, *Secure Hash Standard (SHS)* — https://csrc.nist.gov/pubs/fips/180-4/final
- Python Software Foundation, standard-library docs for `base64`, `binascii`, `urllib.parse`,
  `html`, `json`, `csv`, `hashlib` — https://docs.python.org/3/library/index.html
- GCHQ, *CyberChef* (run locally) — https://github.com/gchq/CyberChef
- MITRE ATT&CK, *Obfuscated Files or Information* (T1027) and *Deobfuscate/Decode Files or
  Information* (T1140) — https://attack.mitre.org/techniques/T1027/

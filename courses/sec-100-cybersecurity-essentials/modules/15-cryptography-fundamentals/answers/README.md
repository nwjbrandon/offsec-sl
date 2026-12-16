# Answers: Cryptography Fundamentals

Course: SEC-100, Module 15 · Worked solutions to `lab/README.md`

Spoilers ahead. Try each exercise before reading. All commands are run from the `lab/` directory,
inside the container (`docker compose exec lab bash`) or locally after `python3 setup.py`.

A note on per-build values: `setup.py` generates a fresh HMAC key, RSA key, salts and GCM nonce each
time it runs, so the **HMAC tag (Ex 3), the signature (Ex 5), and the salts (Ex 4)** differ between
builds. The *methods* below are stable, and `check.py` recomputes the integrity answers from the
files, so your values will grade correctly even though they differ from any literal shown here. The
artifact digest (Ex 1), the passwords (Ex 4), the ECB marker (Ex 2) and the flag (Ex 6) are fixed.

---

## Exercise 1 — Verify integrity with a hash

Compute the digest of each file and compare to the published one:

```bash
sha256sum data/artifact.bin data/artifact_tampered.bin
cat data/artifact.sha256
```

`data/artifact.bin` has a fixed content, so its digest is always:

```
e15a8d7458d23e45610584c941a2730f040d8ecf6aa0e6b640ceb00b2d7b3850  artifact.bin
```

That equals the published value, so `artifact.bin` is authentic. The tampered file differs in one
sentence ("protected" → "corrupted"), and because of the **avalanche effect** its digest is utterly
different — not "close", completely unrelated. That total change from a tiny edit is exactly what makes
a hash a reliable tamper detector.

```
q1_sha256    = e15a8d7458d23e45610584c941a2730f040d8ecf6aa0e6b640ceb00b2d7b3850
q1_authentic = artifact.bin
```

**Dead end worth knowing:** do not eyeball the two files and guess — the edit is one word deep in the
text. The hash is what makes the decision objective, which is the whole point of integrity checking.

---

## Exercise 2 — Watch ECB leak the pattern

```bash
python3 ecb_leak.py
```

The AES-ECB rendering clearly shows a word spelled in `#` characters:

```
######  ######  ####    ##      ######  ######  ##  ##
######  ######  ####    ##      ######  ######  ##  ##
##      ##      ##  ##  ##      ##      ##  ##  ##  ##
...
```

which reads **ECBLEAK**. The CBC and GCM renderings are a structureless fill. The reason is printed
under each: ECB produces only **2 distinct ciphertext blocks** across the whole image (one for the
"ink" pixel value, one for the background), because ECB encrypts every identical 16-byte plaintext
block to the identical ciphertext block. CBC and GCM each produce **540 distinct blocks** — chaining
(CBC) and the counter stream (GCM) make identical plaintext blocks encrypt differently by position, so
no pattern survives.

```
q2_leak_mode = ecb
q2_marker    = ECBLEAK
```

This is the classic "ECB penguin": encrypting a picture in ECB leaves the picture visible. It is why
ECB must never be used for real data, and why authenticated modes (GCM) are the default.

---

## Exercise 3 — Authenticate a message with HMAC, catch the forgery

First see what the attacker changed:

```bash
diff data/order.txt data/order_modified.txt
```

The "TO" account and the amount were altered (250.00 → 9500.00, to a different account). Now compute
the HMAC of each candidate with the shared key and compare to the issued tag:

```bash
KEY=$(xxd -p -c 256 data/hmac.key)
openssl dgst -sha256 -mac HMAC -macopt hexkey:$KEY data/order.txt
openssl dgst -sha256 -mac HMAC -macopt hexkey:$KEY data/order_modified.txt
cat data/order.hmac
```

Or in Python:

```python
import hmac, hashlib
key = open("data/hmac.key","rb").read()
for f in ("data/order.txt","data/order_modified.txt"):
    print(f, hmac.new(key, open(f,"rb").read(), hashlib.sha256).hexdigest())
```

Only `order.txt`'s tag matches the value in `order.hmac`. The attacker could change the message bytes,
but **could not produce a matching tag** because they do not hold the key — that is integrity *and*
authentication in one. Record the genuine filename and its tag (yours will differ per build):

```
q3_authentic = order.txt
q3_hmac      = <the 64-hex tag that matched order.hmac in your build>
```

**Why not a plain hash?** If the sender had published only `sha256(order.txt)`, the attacker would
simply recompute `sha256(order_modified.txt)` and swap both — a bare hash has no secret, so it cannot
prove *who* produced it. HMAC's key is what defeats that.

---

## Exercise 4 — Crack weak password storage

`data/hashes.txt` documents its three formats in the header. A single loop over the wordlist cracks
all three:

```python
import hashlib, time
words = [w.strip() for w in open("data/wordlist.txt") if w.strip()]
for line in open("data/hashes.txt"):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    p = line.split(":")
    if p[0] == "fast":                                   # sha256(pw)
        tgt = p[2]
        print("fast  ", next(w for w in words if hashlib.sha256(w.encode()).hexdigest()==tgt))
    elif p[0] == "salted":                               # sha256(salt+pw)
        salt, tgt = bytes.fromhex(p[2]), p[3]
        print("salted", next(w for w in words if hashlib.sha256(salt+w.encode()).hexdigest()==tgt))
    elif p[0] == "slow":                                 # pbkdf2(pw,salt,iters)
        iters, salt, tgt = int(p[2]), bytes.fromhex(p[3]), p[4]
        t=time.time()
        pw = next(w for w in words if hashlib.pbkdf2_hmac("sha256",w.encode(),salt,iters).hex()==tgt)
        print("slow  ", pw, f"({time.time()-t:.2f}s)")
```

Recovered plaintexts:

```
q4_pw_fast   = sunflower42
q4_pw_salted = brass-kettle-9
q4_pw_slow   = violet-sunset
```

**What to notice.** The fast and salted hashes fall essentially instantly — SHA-256 is designed to be
fast, so a GPU would try billions of candidates per second. The salt does *not* slow down cracking a
specific target; its job is to stop precomputed (rainbow-table) attacks and to hide the fact that two
users chose the same password. Only the PBKDF2 record is noticeably slower *per guess*, and here the
iteration count is deliberately small (120,000) so the lab stays quick. Real systems set the work
factor far higher (and prefer Argon2/scrypt, which are also memory-hard). That cost-per-guess is the
entire defence against offline cracking.

---

## Exercise 5 — Verify a digital signature

```bash
openssl dgst -sha256 -verify data/signer_pub.pem -signature data/release.sig data/release.txt
openssl dgst -sha256 -verify data/signer_pub.pem -signature data/release.sig data/release_tampered.txt
```

The first prints `Verified OK`; the second prints a verification failure. The signature was produced
over `release.txt` with the maintainer's **private** key (which you never see); you verify with the
**public** key. Because the tampered file (`artifact: toolkit.tar.gz` changed to `backdoor.tar.gz`)
hashes differently, its signature check fails.

```
q5_release  = valid
q5_tampered = invalid
```

This is exactly how signed software updates work: you hold the vendor's public key, and verification
tells you both that the file is unchanged (**integrity**) and that only the vendor's private key could
have signed it (**authentication + non-repudiation**). You can verify but, lacking the private key,
could never forge a signature — the asymmetry that a shared-key MAC cannot give you.

---

## Exercise 6 — Capstone: open the authenticated vault

Slice the file into its parts, derive the key from the password with PBKDF2, and decrypt with
AES-256-GCM:

```python
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

blob = open("data/vault.bin","rb").read()
salt, nonce, ct = blob[:16], blob[16:28], blob[28:]
key = hashlib.pbkdf2_hmac("sha256", b"correct-horse-staple", salt, 200_000, 32)
print(AESGCM(key).decrypt(nonce, ct, None).decode())
```

Output:

```
FLAG{authenticated_encryption_wins}
```

```
q6_flag = FLAG{authenticated_encryption_wins}
```

**Task B — the tamper test.** Flip one byte of the ciphertext and decrypt again:

```python
bad = bytearray(ct); bad[0] ^= 0x01
AESGCM(key).decrypt(nonce, bytes(bad), None)   # raises cryptography.exceptions.InvalidTag
```

It raises `InvalidTag` instead of returning corrupted plaintext. GCM computes an authentication tag
over the ciphertext; any change makes the tag check fail, so decryption refuses outright. That is
**authenticated encryption**: confidentiality (you could not read the flag without the key) *and*
integrity (tampering is detected) in one operation. The exercise chains three module ideas — a slow
KDF turns a human password into a 256-bit key, AES-GCM provides the confidentiality, and GCM's tag
provides the integrity — which is the same division of labour TLS uses on every HTTPS connection.

---

## Self-check quiz

1. Encryption provides confidentiality. Which goal does it **not** provide on its own, and what kind
   of scheme fixes that by bundling it in?
2. Why is AES-ECB unsafe, in one sentence? What should you use instead?
3. What is an IV/nonce, does it need to be secret, and what is the one rule they share?
4. You see a password database stored as unsalted SHA-256. Give the two separate reasons this is weak,
   and the correct way to store passwords.
5. Both HMAC and a digital signature prove integrity and authentication. What does a signature give
   that an HMAC cannot, and why?
6. Why are MD5 and SHA-1 unacceptable for digital signatures today, while a plain SHA-256 checksum of
   a download is still fine for catching accidental corruption?
7. In a TLS handshake, which job is done by asymmetric cryptography and which by symmetric
   cryptography, and why split the work that way?
8. Why must keys, IVs and salts come from a CSPRNG (e.g. `secrets`/`os.urandom`) rather than an
   ordinary random function?

### Answers

1. **Integrity.** Encryption hides data but does not, by itself, prove it arrived unchanged — an
   attacker can often flip ciphertext bits to corrupt the plaintext. **Authenticated encryption
   (AEAD)** such as AES-GCM or ChaCha20-Poly1305 adds an authentication tag so tampering is detected.
2. Identical plaintext blocks encrypt to identical ciphertext blocks, so patterns/structure leak
   straight through (the "ECB penguin"). Use an **authenticated mode (AES-GCM)** instead.
3. A non-secret value that makes encrypting the same plaintext twice produce different ciphertext. It
   does **not** need to be secret. The shared rule: **never reuse one with the same key** (and in CBC
   it must also be unpredictable; in GCM/CTR it must never repeat).
4. (a) **No salt** lets attackers use precomputed rainbow tables and reveals users who share a
   password; (b) **SHA-256 is fast**, so billions of guesses per second are feasible. Correct storage:
   a **per-user random salt plus a deliberately slow KDF** — Argon2id, scrypt, bcrypt, or PBKDF2 with a
   high work factor.
5. **Non-repudiation.** A signature is made with a private key only the signer holds, so a third party
   can prove the signer produced it. An HMAC uses a *shared* key, so either party holding the key could
   have made the tag — neither can prove to an outsider that the *other* did.
6. Both are **collision-broken**: an attacker can craft two different inputs with the same digest,
   which breaks signatures and certificates (where an adversary chooses the data). A SHA-256 checksum
   against **accidental** corruption faces no adversary choosing collisions, so it still serves that
   non-security integrity role — though SHA-256 is the modern default regardless.
7. **Asymmetric** crypto authenticates the server (via its certificate) and performs the key exchange
   ((EC)DHE) to agree a fresh shared secret; **symmetric** crypto (AES-GCM / ChaCha20-Poly1305) then
   encrypts all the bulk traffic. The split is because asymmetric operations are slow but solve key
   distribution and identity, while symmetric is fast and ideal for bulk data — so you use the slow
   tool briefly to set up the fast tool.
8. Ordinary RNGs (`random`, `rand()`, `Math.random()`) are predictable: from a few outputs an attacker
   can reconstruct their state and predict future values, which would let them predict keys, IVs and
   salts and defeat the cryptography entirely. A CSPRNG is designed to make that infeasible.

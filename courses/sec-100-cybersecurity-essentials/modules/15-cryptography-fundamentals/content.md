# Cryptography Fundamentals

Course: SEC-100, Module 15 · Level 100 (Foundational)

Nearly everything you trust on a modern network is held together by cryptography. The padlock in your
browser, the signature on a software update, the way your password is stored, the integrity of a
backup, the privacy of a message — all of it rests on a small set of mathematical building blocks.
This module introduces those blocks: what each one does, which problem it solves, how they are
combined, and — just as important for a security professional — how they are commonly *misused*.

Module 07 drew a line we will lean on heavily here: **encoding is not encryption, and hashing is
neither.** Base64 is reversible by anyone and protects nothing; a hash is a one-way fingerprint with
no key. This module is about the third category — real cryptography, where a secret (a key) changes
what an attacker can and cannot do. If that distinction is fuzzy, re-read module 07's section on it
before continuing.

This is an introductory, hands-on module. We explain concepts from first principles and we run real
tools, but we do **not** go into the number theory, the proofs, or implementation-level attacks
(padding oracles, timing side channels, lattice attacks). The goal is a correct working mental model
and the judgement to use vetted tools correctly — not to make you a cryptographer.

## Learning objectives

By the end of this module you should be able to:

1. State the four goals cryptography provides — confidentiality, integrity, authentication,
   non-repudiation — and name which primitive delivers each.
2. Explain symmetric encryption (AES), the difference between block and stream ciphers, and why the
   mode of operation matters — in particular why ECB is unsafe and why authenticated modes like GCM
   are the modern default.
3. Explain asymmetric (public-key) cryptography — the key-pair idea, RSA and ECC, and how key
   exchange such as Diffie-Hellman lets two parties agree on a secret over an open channel.
4. Describe cryptographic hashing (SHA-2/SHA-3), its security properties, why MD5 and SHA-1 are
   broken, and how HMAC and digital signatures build on hashing.
5. Store passwords correctly with a salt and a slow key-derivation function (bcrypt, scrypt, Argon2,
   PBKDF2), and explain why a plain fast hash is the wrong tool.
6. Outline how PKI and TLS use these primitives together — certificates, certificate authorities,
   and the handshake — and recognise the common ways cryptography is implemented insecurely.

## Background

### What cryptography is for: four goals

Cryptography is not one thing. It is a toolbox, and each tool exists to provide one or more of four
distinct security goals. Keep these straight and most of the subject organises itself.

```
   GOAL              plain-English question it answers          primitive that provides it
   ----------------  ------------------------------------------ ---------------------------------
   Confidentiality   "Can an eavesdropper read this?"           encryption (symmetric / asymmetric)
   Integrity         "Has this been changed in transit/storage?" hash, MAC, signature
   Authentication    "Is this really who/what it claims to be?"  MAC (shared key), signature (keys)
   Non-repudiation   "Can the sender later deny they sent it?"   digital signature only
```

Two subtleties beginners miss:

- **Confidentiality does not give you integrity.** Encrypting a message hides it, but on its own does
  not prove it arrived unchanged. An attacker who cannot read the ciphertext can often still flip bits
  in it and corrupt the plaintext in predictable ways. That is why modern encryption *bundles in*
  integrity (authenticated encryption — see GCM below).
- **A shared-key MAC gives authentication but not non-repudiation.** If Alice and Bob share one secret
  key, a valid MAC proves the message came from *someone who holds the key* — but that is either of
  them, so neither can prove to a third party that the *other* sent it. Only asymmetric signatures,
  where the signer holds a private key nobody else has, give non-repudiation.

(Note: *availability* — the third leg of the CIA triad from module 01 — is not a cryptographic goal.
Encryption can even hurt availability, as ransomware demonstrates. Keep the triad and these four
crypto goals as related but separate lists.)

### A vocabulary floor

- **Plaintext** — the original readable data. **Ciphertext** — the scrambled output.
- **Cipher** — the algorithm (AES, RSA). **Key** — the secret that parameterises it.
- **Kerckhoffs's principle** — a system must stay secure even if everything about it *except the key*
  is public. The corollary you will repeat for the rest of your career: the secrecy lives in the key,
  never in the algorithm. "Secret" or home-grown algorithms are a red flag, not a feature.
- **Encryption** is reversible *with the key*. **Hashing** is one-way, keyless. **Encoding** (module
  07) is reversible by anyone. Three different things.

### Symmetric encryption: one shared key

In **symmetric** cryptography the *same* key both encrypts and decrypts. It is fast and is what
actually protects bulk data (files, disk volumes, the payload of a TLS connection). Its hard problem
is **key distribution**: both parties must already share the secret key, and getting that key to the
other side securely is exactly the problem encryption was supposed to solve. (Asymmetric crypto, next,
exists largely to solve this.)

The dominant symmetric cipher is **AES** (Advanced Encryption Standard), standardised by NIST in 2001.
It uses a 128-, 192-, or 256-bit key; AES-128 and AES-256 are both considered secure today. AES is a
**block cipher**: it encrypts data in fixed-size chunks of 16 bytes (128 bits) at a time.

**Block vs stream ciphers:**

- A **block cipher** transforms fixed-size blocks. Real messages are rarely an exact multiple of the
  block size and have internal structure, so a block cipher must be used with a *mode of operation*
  that says how to handle multiple blocks (see below). This is where most real-world mistakes happen.
- A **stream cipher** produces a continuous keystream of pseudo-random bytes that is XORed with the
  plaintext one byte at a time (recall XOR from module 07). ChaCha20 is the modern, well-regarded
  example; the old RC4 is broken and must not be used. Several AES *modes* (CTR, GCM) turn the AES
  block cipher into a stream cipher internally.

#### Modes of operation, and why ECB is dangerous

A mode of operation is the recipe for applying a block cipher to data longer than one block. The mode
you pick matters as much as the cipher.

**ECB (Electronic Codebook)** is the naive mode: chop the plaintext into 16-byte blocks and encrypt
each one independently with the key. The fatal flaw follows directly: **identical plaintext blocks
produce identical ciphertext blocks.** Patterns in the data survive encryption. The famous
demonstration is encrypting a bitmap image in ECB — the outline of the picture is still clearly
visible in the "encrypted" output, because large areas of one colour become large areas of one
repeated ciphertext block. ECB leaks structure, enables block shuffling and replay, and must never be
used for real data. (You will see this with your own eyes in the lab.)

```
   ECB:  every block encrypted alone, no chaining
   P1 -> [E_k] -> C1      P2 -> [E_k] -> C2      P3 -> [E_k] -> C3
   if P1 == P3  then  C1 == C3   <-- the leak: equal inputs give equal outputs
```

**CBC (Cipher Block Chaining)** fixes the pattern leak by XORing each plaintext block with the
*previous* ciphertext block before encrypting, so identical plaintext blocks encrypt differently
depending on position. The first block has no predecessor, so it is XORed with a random
**Initialisation Vector (IV)** — a non-secret, unpredictable value that must be fresh for every
message. Reusing an IV, or using a predictable one, breaks CBC's security. CBC provides confidentiality
but **no integrity** on its own, and it has sharp edges (padding) that have caused real attacks.

```
   CBC:  each block chained to the one before
            IV
            |
   P1 -->(XOR)--> [E_k] --> C1 --+
                                 |
   P2 ----------->(XOR)--> [E_k] --> C2  ...
                   ^-- previous ciphertext feeds the next block
```

**GCM (Galois/Counter Mode)** is the modern default. It turns AES into a stream cipher (counter mode)
*and* computes an authentication tag over the ciphertext, so decryption fails loudly if even one bit
was altered. This is **authenticated encryption (AEAD)**: confidentiality and integrity in one
operation. GCM uses a **nonce** (number-used-once) that, like an IV, must never repeat under the same
key — nonce reuse in GCM is catastrophic and leaks the authentication key. ChaCha20-Poly1305 is an
equally good AEAD alternative, especially where hardware AES is unavailable.

**The rule for this course:** use an authenticated mode (AES-GCM or ChaCha20-Poly1305). Never ECB. If
you use CBC or CTR you must add a separate MAC — which is exactly the error-prone wiring that AEAD
exists to remove.

#### IVs and nonces in one line

An **IV/nonce** is a non-secret value that makes encrypting the *same* plaintext twice produce
*different* ciphertext, so an observer cannot tell when a message repeats. It is not a key and does not
need to be secret, but depending on the mode it must be either unpredictable (CBC) or never-repeating
(CTR/GCM). Generate it with a cryptographically secure random generator (below), store/transmit it
alongside the ciphertext, and never reuse it.

### Asymmetric encryption: a key *pair*

**Asymmetric** (public-key) cryptography uses two mathematically linked keys: a **public key** you can
hand to anyone, and a **private key** you guard. What one key does, only the other can undo. This
single idea solves the key-distribution problem and enables signatures.

- **To send confidentially:** encrypt with the recipient's *public* key; only their *private* key can
  decrypt. Anyone can send you a secret; only you can read it.
- **To sign:** the signer processes a message with their *private* key; anyone can verify with the
  *public* key. Only the holder of the private key could have produced it — that is authentication and
  non-repudiation.

The two main families:

- **RSA** — the classic, based on the difficulty of factoring large numbers. Still widely used.
  Secure key sizes today are **2048-bit minimum, 3072-bit preferred**; 1024-bit RSA is broken.
- **ECC (Elliptic Curve Cryptography)** — based on the elliptic-curve discrete-log problem. It gives
  equivalent security to RSA with *much* smaller keys (a 256-bit curve ≈ 3072-bit RSA), so it is faster
  and now the default for new systems. Curve25519 (for key exchange, "X25519") and Ed25519 (for
  signatures) are the modern favourites.

Asymmetric crypto is comparatively **slow**, so it is almost never used to encrypt bulk data directly.
Instead it does two small, high-value jobs: establish or transport a symmetric key, and sign things.

#### Key exchange: Diffie-Hellman, conceptually

**Diffie-Hellman (DH)** lets two parties who have never met agree on a shared secret over a channel an
eavesdropper is watching — without ever sending the secret itself. The paint-mixing analogy: both agree
on a public "colour", each privately mixes in a secret colour and swaps the results; each then adds
their own secret again. Both arrive at the same final mixture, but an eavesdropper who saw only the
exchanged mixtures cannot separate out the secret colours. Mathematically it uses the one-way ease of
exponentiation versus the hardness of the discrete logarithm.

```
          public: base g, modulus p
   Alice: secret a  --> sends  g^a mod p  -->
   Bob:   secret b  <-- sends  g^b mod p  <--
   shared secret:  Alice computes (g^b)^a,  Bob computes (g^a)^b,  both == g^(ab) mod p
   eavesdropper sees g^a and g^b but cannot feasibly recover a, b, or g^(ab)
```

The modern elliptic-curve form (**ECDHE**) with a fresh (ephemeral) key per session is what TLS uses,
and it provides **forward secrecy**: even if the server's long-term private key is stolen later, past
recorded sessions stay secret because their one-time DH secrets were never stored.

### Hashing, revisited for security

Module 07 used hashes as integrity checks and identifiers. For *security* use, a cryptographic hash
function must have three properties:

- **Preimage resistance** — given a digest, you cannot find an input that produces it (one-wayness).
- **Second-preimage resistance** — given one input, you cannot find a *different* input with the same
  digest.
- **Collision resistance** — you cannot find *any* two different inputs with the same digest.

Use **SHA-256** (SHA-2 family) as your default; **SHA-3** and SHA-512 are also fine. **MD5 and SHA-1
are cryptographically broken** — practical collisions have been produced for both (MD5 since 2004;
SHA-1's first public collision, "SHAttered", in 2017). That means they must not be used where
collision resistance matters: digital signatures, certificates, or any integrity decision an adversary
might attack. They still appear as fast non-adversarial checksums and as malware identifiers (module
27), but treat any *security* reliance on them as a finding.

A critical warning that leads straight into the next section: **a cryptographic hash is designed to be
fast, which makes it the wrong tool for storing passwords.** Fast means an attacker can try billions of
guesses per second.

### Message authentication (HMAC) and digital signatures

A bare hash proves integrity only if the attacker cannot also recompute it. Since hash functions are
public and keyless, anyone who changes the data can just recompute a matching hash. To tie integrity to
a *secret*, you need a keyed construction.

- **MAC (Message Authentication Code)** — a tag computed from the message *and a shared secret key*.
  The receiver, who has the same key, recomputes the tag; a match proves the message is unaltered
  **and** came from someone holding the key (integrity + authentication). **HMAC** is the standard,
  well-analysed way to build a MAC from a hash function (e.g. HMAC-SHA256). Do not invent your own by
  concatenating a key and hashing — that has known weaknesses; use HMAC.
- **Digital signature** — the asymmetric analogue. The signer hashes the message and transforms the
  digest with their *private* key; anyone verifies with the *public* key. Unlike a MAC, the verifier
  does not hold the signing secret, so a signature also gives **non-repudiation**. RSA (use PSS
  padding, not legacy PKCS#1 v1.5, for new designs) and Ed25519 are the common schemes.

```
   HMAC:        tag = HMAC( key , message )          shared key -> integrity + authentication
   Signature:   sig = Sign( private_key , hash(message) )   verify with public_key
                                                            -> integrity + authn + non-repudiation
```

### Password storage: salts and slow KDFs

Never store passwords in plaintext, and — despite what the previous paragraphs might suggest — **do not
store them with a plain cryptographic hash either.** Two problems:

1. **No salt → precomputation.** If every user's password is hashed the same way, identical passwords
   produce identical hashes, and attackers use precomputed tables ("rainbow tables") to reverse common
   ones instantly. The fix is a **salt**: a unique random value stored per user and mixed into the
   hash, so identical passwords hash differently and precomputed tables are useless.
2. **Fast hash → fast guessing.** SHA-256 is built for speed; a GPU tries billions of candidates per
   second. Salting does not slow down guessing a *specific* user's password.

The correct tool is a **password hashing function / slow key-derivation function (KDF)** that is
*deliberately* expensive — in CPU time and, better, in memory — so each guess costs the attacker real
resources while a single legitimate login stays cheap. Use, in rough order of preference:

- **Argon2** (specifically Argon2id) — the current recommendation; memory-hard, tunable.
- **scrypt** — memory-hard, well regarded.
- **bcrypt** — older but still solid; note its ~72-byte input limit.
- **PBKDF2** — acceptable and widely available (and FIPS-approved); use a high iteration count. Weakest
  of the four because it is not memory-hard, so pick a large iteration count.

All of these take a salt and a cost/work factor. As hardware gets faster you raise the work factor.
You will feel the deliberate slowness — and why it matters — in the lab, where you crack a fast hash in
a blink and a slow KDF much more reluctantly.

### Randomness: the silent dependency

Every piece above assumes good randomness — keys, IVs, nonces, salts, DH secrets must be
*unpredictable*. Ordinary "random" functions (`random` in Python, `rand()` in C, `Math.random()` in
JS) are **not** cryptographically secure: their output can be predicted from a few samples. You must
use a **CSPRNG** (cryptographically secure pseudo-random number generator): Python's `secrets` module
or `os.urandom`, `/dev/urandom` on Linux, or your language's dedicated secure API. Predictable keys and
IVs have sunk otherwise-sound systems — weak randomness turns strong crypto into no crypto.

### PKI and TLS: putting it together

Public-key crypto has a bootstrapping problem: if you fetch a public key over the network, how do you
know it really belongs to `bank.example` and not an attacker? The answer is **PKI (Public Key
Infrastructure)** built on **digital certificates** and **Certificate Authorities (CAs)**.

- A **certificate** is a document binding an identity (a domain name) to a public key, **signed by a
  CA**. It is essentially the CA vouching, with its signature, "this public key belongs to this site."
- Your operating system and browser ship with a list of **trusted root CAs**. Trust chains: a root CA
  signs intermediate CAs, which sign site certificates. Your client verifies the chain up to a root it
  already trusts.
- If a certificate is expired, self-signed, for the wrong name, or signed by an untrusted CA, the
  client warns you. Those warnings exist to stop impersonation — do not teach users to click through
  them.

**TLS** (the "S" in HTTPS; module 10 showed you plaintext HTTP on the wire) uses everything in this
module at once. Conceptually, a TLS handshake:

```
   1. Client -> Server:  "hello", supported ciphers, a random value
   2. Server -> Client:  chosen cipher, server random, and its CERTIFICATE (public key + CA signature)
   3. Client: verifies the certificate chain against its trusted roots  (authentication via PKI)
   4. Both: run an (EC)DHE key exchange to agree a fresh shared secret  (key exchange, forward secrecy)
   5. Both: derive symmetric session keys from that secret              (KDF)
   6. All further traffic: encrypted with AES-GCM / ChaCha20-Poly1305   (symmetric AEAD = bulk crypto)
```

Notice the division of labour: asymmetric crypto authenticates the server and agrees a key; symmetric
AEAD does the fast bulk encryption; hashing/HMAC underpins the integrity throughout. That pattern —
"use slow public-key crypto to set up fast symmetric crypto" — recurs everywhere, from TLS to SSH to
encrypted messaging to signed software updates.

## Technique walkthroughs

Try every command. The lab provides a pinned environment; the one-liners below also run on any Linux
or macOS with `openssl` and Python 3.

### 1. Hashing for integrity (and seeing the avalanche effect)

```bash
echo -n "transfer 100" > msg.txt
sha256sum msg.txt                       # 64 hex chars
python3 -c "import hashlib; print(hashlib.sha256(open('msg.txt','rb').read()).hexdigest())"

echo -n "transfer 900" > msg2.txt       # change ONE character
sha256sum msg2.txt                      # a completely different digest -- the avalanche effect
```

Expected result: a one-character change produces an entirely different digest, with no resemblance to
the first — which is exactly why a hash detects tampering.

### 2. Symmetric encryption with OpenSSL, and the ECB leak

```bash
# Generate a key and IV (hex). In real code a CSPRNG produces these; here openssl does.
KEY=$(openssl rand -hex 32)             # 256-bit key
IV=$(openssl rand -hex 16)              # 128-bit IV/nonce

# Encrypt a file with AES-256-CBC (authenticated modes via the CLI are fiddly; we use the lab script
# for GCM). -pbkdf2 would derive a key from a passphrase; here we pass the raw key.
openssl enc -aes-256-cbc -K $KEY -iv $IV -in secret.txt -out secret.cbc
openssl enc -d -aes-256-cbc -K $KEY -iv $IV -in secret.cbc -out secret.out   # decrypt
```

The ECB pattern leak is best *seen*, not described — the lab's `ecb_leak.py` encrypts a structured
image in ECB vs CBC and renders both so you can read the leaked word out of the ECB output.

### 3. HMAC: integrity tied to a secret

```bash
KEY=$(openssl rand -hex 32)
openssl dgst -sha256 -mac HMAC -macopt hexkey:$KEY message.txt    # prints the HMAC tag

# In Python (what the lab uses) -- constant-time comparison is important:
python3 - <<'PY'
import hmac, hashlib
key = b"shared-secret-key"
msg = open("message.txt","rb").read()
tag = hmac.new(key, msg, hashlib.sha256).hexdigest()
print(tag)
# verify: hmac.compare_digest(tag, received_tag)  -- never == , to avoid timing leaks
PY
```

Change one byte of `message.txt` and the tag changes; an attacker without the key cannot produce a
matching tag for their altered message. That is integrity *plus* authentication.

### 4. Password hashing: fast hash vs salted slow KDF

```bash
python3 - <<'PY'
import hashlib, secrets, time
pw = b"sunflower42"

# WRONG for passwords: a single fast hash. Billions/sec on a GPU.
print("sha256 :", hashlib.sha256(pw).hexdigest())

# RIGHT: a salt + a slow KDF. Stdlib gives PBKDF2 and scrypt.
salt = secrets.token_bytes(16)                      # CSPRNG salt, stored per user
t=time.time(); dk = hashlib.pbkdf2_hmac("sha256", pw, salt, 200_000); dt=time.time()-t
print("pbkdf2 :", dk.hex(), f"({dt*1000:.0f} ms for ONE guess)")
PY
```

Expected result: the SHA-256 line is instant; the PBKDF2 line takes a noticeable fraction of a second
*per guess*. Multiply that by billions and you see why slow KDFs defeat offline cracking.

### 5. Asymmetric keys, signing, and verifying with OpenSSL

```bash
# Generate an RSA key pair (3072-bit). The public key is extracted from the private key.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out priv.pem
openssl pkey -in priv.pem -pubout -out pub.pem

# Sign a file with the PRIVATE key, verify with the PUBLIC key.
openssl dgst -sha256 -sign priv.pem -out release.sig release.txt
openssl dgst -sha256 -verify pub.pem -signature release.sig release.txt   # -> "Verified OK"

# Tamper with the file, verify again -> "Verification Failure".
```

Expected result: the untouched file verifies; any change to the file (or the signature) fails
verification. The signer's private key never leaves their possession; verification needs only the
public key.

### 6. Inspecting a TLS certificate

```bash
# Read a certificate file (PEM) and show who it is for, who signed it, and its validity dates.
openssl x509 -in server.crt -noout -subject -issuer -dates
openssl x509 -in server.crt -noout -text | less        # the full certificate, including the public key
```

Expected result: you can read the Subject (the identity), the Issuer (the CA that signed it), the
validity window, and the embedded public key — the pieces a client checks during the handshake.

## Tools reference

| Tool | What it does | One-line example |
|------|--------------|------------------|
| `openssl enc` | symmetric encrypt/decrypt | `openssl enc -aes-256-cbc -pbkdf2 -in f -out f.enc` |
| `openssl dgst` | hashes, HMAC, sign/verify | `openssl dgst -sha256 -sign priv.pem -out f.sig f` |
| `openssl genpkey` / `pkey` | generate/inspect key pairs | `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072` |
| `openssl x509` | read/inspect certificates | `openssl x509 -in c.crt -noout -subject -dates` |
| `openssl rand` | CSPRNG bytes (keys, IVs, salts) | `openssl rand -hex 32` |
| `sha256sum` / `shasum -a 256` | file digest for integrity | `sha256sum file` |
| Python `hashlib` | hashes + `pbkdf2_hmac`, `scrypt` | `hashlib.sha256(b).hexdigest()` |
| Python `hmac` | HMAC + `compare_digest` | `hmac.new(key, msg, hashlib.sha256)` |
| Python `secrets` / `os.urandom` | CSPRNG for keys/salts/nonces | `secrets.token_bytes(16)` |
| Python `cryptography` (pyca) | vetted AES-GCM, RSA/EC, X.509 | `AESGCM(key).encrypt(nonce, data, None)` |

Rule of thumb: for anything beyond a one-off experiment, reach for the **`cryptography`** library (or
your platform's vetted equivalent), not raw primitives you wire together yourself.

## Common pitfalls

- **Rolling your own crypto.** The single biggest mistake. Designing a cipher, a protocol, or even just
  combining primitives yourself almost always introduces a subtle, fatal flaw. Use vetted, maintained
  libraries and standard constructions. "It looks scrambled to me" is not a security analysis.
- **ECB mode.** Leaks patterns, enables block manipulation. Never use it. Prefer authenticated modes
  (GCM, ChaCha20-Poly1305).
- **Encryption without integrity.** Confidentiality alone lets attackers tamper. Use AEAD, or you will
  eventually need to bolt on a MAC correctly, which is harder than it looks.
- **Reusing or predicting IVs/nonces.** Fresh, correctly-generated IV/nonce per message. Nonce reuse in
  GCM is catastrophic. CBC needs unpredictable IVs.
- **Weak randomness.** Using a non-cryptographic RNG for keys/IVs/salts. Always use a CSPRNG
  (`secrets`, `os.urandom`, `openssl rand`).
- **Fast hashes for passwords.** SHA-256/MD5 (even salted) are wrong for password storage. Use Argon2,
  scrypt, bcrypt, or PBKDF2 with a high work factor and a per-user salt.
- **Unsalted password hashes.** Enable rainbow-table precomputation and reveal duplicate passwords.
- **Trusting MD5/SHA-1 for security.** Both are collision-broken; unacceptable for signatures or
  certificates. SHA-256 is the baseline.
- **Confusing encoding/hashing/encryption.** (Module 07.) Base64 is not encryption; a hash is not
  encryption; neither provides confidentiality. If no key is involved, nothing is being kept secret.
- **Non-constant-time comparison of secrets.** Comparing MACs/tokens with `==` can leak via timing; use
  `hmac.compare_digest` or the library's verify function.
- **Hardcoded keys / keys in source control.** A secret committed to a repo or baked into a binary is
  not secret. Keys belong in a secrets manager or protected key store, never in code or config pushed
  to Git.

## Detection and mitigation

This is a foundational, non-offensive module, but the defensive posture is the whole point:

- **Prefer managed, authenticated encryption.** Default to AES-GCM or ChaCha20-Poly1305 through a
  vetted library. Treat ECB usage, encryption-without-authentication, and home-grown ciphers as
  findings in code review.
- **Enforce modern algorithms and sizes.** Flag MD5/SHA-1 in security contexts, RSA keys under 2048
  bits, and TLS configurations that permit obsolete versions or ciphers. Scanners (module 26) and TLS
  test tools report these directly.
- **Store passwords with a salted slow KDF**, and keep the work factor under review as hardware
  improves. A leaked database of fast-hashed passwords is effectively a leaked database of passwords.
- **Protect key material.** Generate keys with a CSPRNG, store them outside source control (secrets
  manager, HSM, OS key store), rotate them, and scope their access. Scan repositories and build
  artifacts for hardcoded secrets.
- **Validate certificates properly.** Do not disable certificate verification "to make it work."
  Monitor for expiring certificates and for untrusted or misissued ones.
- **Verify signatures on what you run.** Checking the digital signature on software updates and
  packages is how you detect tampered or malicious artifacts before execution.

## Key takeaways

- Cryptography delivers four distinct goals — confidentiality, integrity, authentication,
  non-repudiation. Know which primitive provides each; encryption alone does **not** give integrity.
- **Symmetric** (AES) is fast and encrypts bulk data but needs a shared key. Use an **authenticated
  mode (GCM)**; never ECB (it leaks patterns); use a fresh IV/nonce every time.
- **Asymmetric** (RSA, ECC) uses a public/private key pair to solve key distribution and to sign. It is
  slow, so it sets up fast symmetric crypto rather than encrypting bulk data. Diffie-Hellman agrees a
  shared secret over an open channel; ephemeral DH gives forward secrecy.
- **Hashing** (SHA-256/SHA-3) is one-way and keyless, for integrity and identity. MD5 and SHA-1 are
  broken for security. **HMAC** adds a key (integrity + authentication); **signatures** add a key pair
  (+ non-repudiation).
- **Store passwords** with a per-user salt and a deliberately slow KDF (Argon2/scrypt/bcrypt/PBKDF2) —
  never a plain fast hash.
- **PKI/TLS** combine it all: certificates and CAs authenticate, (EC)DHE agrees a key, a KDF derives
  session keys, and AEAD does the bulk encryption.
- Best practice, condensed: **use vetted libraries, authenticated encryption, strong KDFs for
  passwords, a CSPRNG for all key material, and never roll your own crypto.**

## Further reading

Public references only:

- NIST FIPS 197, *Advanced Encryption Standard (AES)* — https://csrc.nist.gov/pubs/fips/197/final
- NIST SP 800-38A (block cipher modes) and SP 800-38D (GCM) —
  https://csrc.nist.gov/pubs/sp/800/38/d/final
- NIST FIPS 180-4, *Secure Hash Standard* and FIPS 202, *SHA-3* —
  https://csrc.nist.gov/pubs/fips/180-4/final · https://csrc.nist.gov/pubs/fips/202/final
- NIST SP 800-132 (PBKDF2) and SP 800-63B (password guidance) —
  https://csrc.nist.gov/pubs/sp/800/63/b/final
- IETF RFC 2104, *HMAC* — https://www.rfc-editor.org/rfc/rfc2104
- IETF RFC 8446, *TLS 1.3* — https://www.rfc-editor.org/rfc/rfc8446
- IETF RFC 9106, *Argon2* — https://www.rfc-editor.org/rfc/rfc9106
- IETF RFC 8032, *EdDSA/Ed25519* — https://www.rfc-editor.org/rfc/rfc8032
- The "SHAttered" SHA-1 collision — https://shattered.io/
- OWASP *Password Storage Cheat Sheet* and *Cryptographic Storage Cheat Sheet* —
  https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- Python Software Foundation, `hashlib`, `hmac`, `secrets` docs — https://docs.python.org/3/library/
- pyca/cryptography documentation — https://cryptography.io/
- MITRE ATT&CK, *Data Encrypted for Impact* (T1486) and *Unsecured Credentials* (T1552) —
  https://attack.mitre.org/techniques/T1486/

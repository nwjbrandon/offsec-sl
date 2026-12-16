# Password Attacks

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 12 · Level 200 (OSCP)

> Official description: *Uncover weak authentication practices using password cracking techniques like
> brute-force, dictionary attacks, and rainbow table methods to improve password security.*

Every module before this one eventually produces a credential or a hash: a `.docm` macro drops you on a
workstation as a user (Module 08), a web flaw dumps a database of password hashes (Modules 06-07), an
exploit lands you a shell (Modules 09-10). The question this module answers is: **given a credential
artifact, how do you turn it into a usable login — and given a reachable login, how do you guess your
way in?** Those are the two halves of password attacks, and the distinction between them governs
everything you do:

- **Online attacks** guess passwords *against a live service* — SSH, RDP, SMB, an HTTP login form. Every
  guess is a network request the service sees, logs, rate-limits and can lock out. Online attacks are
  slow, noisy, and bounded by the service's willingness to answer. You use them when you have a
  reachable login and a *small, targeted* list of guesses.
- **Offline attacks** take a *captured hash* and guess passwords *against your own CPU/GPU*. The target
  never sees a single attempt; you are limited only by your hardware and the strength of the hashing
  algorithm. Offline cracking is where volume lives — billions of guesses — which is why defenders care
  so much about *how* a password is hashed.

The single sentence to keep: **a password's safety is decided by the slowest step an attacker must
take to test a guess.** Online, that step is a network round-trip the service controls. Offline, it is
one invocation of the hash function — so a fast hash (raw MD5, NTLM) is a disaster and a slow,
salted, iterated hash (bcrypt, sha512crypt) is the defence. This module teaches you to run both halves
**only against services and hashes you own**, and then — because you will defend as often as you
attack — how lockouts, strong hashing, MFA and monitoring break each technique.

Everything here runs on a **local Docker range you build**: a Kali attacker, a local SSH server, a local
HTTP-auth page, and a set of **synthetic hashes generated for this lab**. You never brute-force a
third-party service or crack a hash you were not given. Online brute force against anyone else's system
is both illegal and trivially detected; the lab is local precisely so you can practise freely.

## Learning objectives

By the end of this module you should be able to:

1. **Choose online vs. offline** for a given situation, and explain the cost model (network round-trip
   vs. hash invocations) that makes one viable and the other pointless.
2. **Run a targeted online brute-force / password-spray** against a local service with `hydra`, picking
   the right module (`ssh`, `http-get`) and a sane username/password list, and retrieve a protected
   value once you land.
3. **Identify a hash type** from its structure (length, charset, `$id$` prefix) using the format itself
   and `hashid`/`hash-identifier`, and map it to the correct `hashcat -m` / `john --format` mode.
4. **Crack hashes offline** with `hashcat` and `john` across the formats you will actually meet: raw
   **MD5**, **NTLM**, Linux **sha512crypt** and **md5crypt** shadow entries, and a password-protected
   **ZIP** (via `zip2john`).
5. **Use wordlists and rules** to crack passwords that are mutations of dictionary words — writing a
   rule that transforms `summer` into `Summer2024!` — and explain why rule-based attacks beat both pure
   dictionaries and pure brute force.
6. **Apply the defensive controls** that neutralise each attack: account lockout / rate-limiting, slow
   salted hashing, MFA, and the log events that reveal brute force and offline cracking attempts.

## Background

### The two cost models

```
  ONLINE  (against a live service)              OFFLINE (against a captured hash)
  +--------------------------------+            +----------------------------------+
  | guess -> network request       |            | guess -> local hash() -> compare |
  | service validates, logs,       |            | no network, no logs on target    |
  | rate-limits, can LOCK OUT      |            | limited only by your HW + the    |
  | ~tens/sec at best, often less  |            | SPEED of the hash function       |
  +--------------------------------+            +----------------------------------+
     use: few guesses, reachable login             use: you hold the hash, want the
     tool: hydra, medusa, ncrack                   plaintext; tool: hashcat, john
```

The reason the same word ("brute force") describes two wildly different activities is that the *bound*
is different. Online, you might manage tens of guesses per second before a lockout or a WAF stops you;
a 10-million-word list would take days and set off every alarm. Offline, a commodity GPU tests
**billions** of raw-MD5/NTLM guesses per second, so the same list finishes in under a second — but the
*same GPU* tests only tens of thousands of bcrypt guesses per second, because bcrypt is deliberately
slow. Picking the attack, and predicting whether it can possibly finish, is the skill.

### Hashes, salts, and why "rainbow tables" mostly died

A password hash is a one-way function `H(password) = digest`. You cannot invert it, so cracking means
**guess, hash, compare** in a loop. Three properties of `H` decide how fast that loop runs:

- **Speed.** General-purpose hashes (MD5, SHA-1, SHA-256, NTLM) are built to be *fast* — great for
  checksums, terrible for passwords, because fast means an attacker tests more guesses per second.
- **Salt.** A salt is a unique random value mixed into each password before hashing, stored alongside
  the digest. Salts make two users with the same password hash differently, and they defeat
  **precomputation**: you cannot build one big lookup table that works against everyone.
- **Work factor (iteration).** Password-specific hashes (bcrypt, sha512crypt `$6$`, PBKDF2, Argon2,
  scrypt) deliberately run the core function thousands of times, so each guess costs real time.

**Rainbow tables** — the "rainbow table methods" the syllabus names — are a time-memory trade-off:
precompute the hashes of a huge keyspace once, store them cleverly, then look up any captured digest.
They were devastating against *unsalted, fast* hashes (classic LM, raw MD5/NTLM of short passwords).
Modern salted hashes defeat them outright: because every salt changes the output, a precomputed table is
worthless, and you are forced back to per-hash guessing. In practice today you reach for rainbow tables
only against the handful of unsalted legacy formats, and for everything else you run a dictionary or
rule attack with hashcat/john. Know what they are and why they faded; you will rarely deploy one.

### Identifying a hash before you attack it

You cannot crack a hash with the wrong mode. Identification comes from **structure**:

| Clue | Likely format | hashcat `-m` | john `--format` |
|------|---------------|--------------|-----------------|
| 32 hex chars, no prefix | raw MD5 **or** NTLM (ambiguous!) | `0` / `1000` | `raw-md5` / `nt` |
| 40 hex chars | SHA-1 | `100` | `raw-sha1` |
| 64 hex chars | SHA-256 | `1400` | `raw-sha256` |
| `$1$salt$...` | md5crypt (Linux legacy) | `500` | `md5crypt` |
| `$6$salt$...` | sha512crypt (Linux modern) | `1800` | `sha512crypt` |
| `$2a$`/`$2b$...` | bcrypt | `3200` | `bcrypt` |
| `$y$`/`$7$` ... | yescrypt / scrypt family | varies | varies |
| `user:RID:lm:nt:::` | pwdump (NTLM in 4th field) | `1000` | `nt` |

The `$id$` prefix of the Modular Crypt Format is the giveaway for Unix hashes. The dangerous case is the
bare **32 hex characters**: it is *either* raw MD5 *or* NTLM, and the two are different algorithms. You
disambiguate by **context** — a Windows SAM/`secretsdump` dump is NTLM; a web app's user table is more
likely raw MD5. Tools like `hashid` and `hash-identifier` list candidates, but they guess from shape
alone and will happily offer both; your job is to use context to pick. Guessing wrong just means the
crack silently never succeeds.

### Wordlists, rules, and masks

Three ways to generate guesses, from most to least targeted:

- **Dictionary (wordlist) attack.** Try each line of a list. The canonical list is `rockyou.txt`
  (~14M real leaked passwords, shipped in Kali at `/usr/share/wordlists/rockyou.txt.gz`). Fast and
  effective because humans reuse the same passwords. Fails on anything not in the list.
- **Rule-based attack.** Apply *mutations* to each dictionary word: capitalise, append digits, swap
  letters for leet characters, duplicate. One word `summer` becomes `Summer`, `summer1`, `Summer2024!`,
  `s0mmer`, and thousands more. Rules are the highest-value technique in real cracking because they
  model how people *actually* build passwords from a base word plus a predictable tweak. hashcat ships
  rule files (`best64.rule`, `rockyou-30000.rule`, `dive.rule`); john has `--rules` and a config.
- **Mask (brute-force) attack.** Enumerate a defined keyspace by character class — e.g. `?u?l?l?l?l?d?d`
  = upper + four lower + two digits. Only viable for short/known-structure passwords because the
  keyspace explodes with length.

The practical ladder on a hash is: **wordlist → wordlist + rules → mask**, stopping as soon as it
cracks. Rules are where most real wins come from.

### Password spraying (concept)

Classic online brute force fixes a username and tries many passwords — which trips account lockout fast.
**Password spraying** inverts it: fix *one* weak password (`Autumn2024!`, `Welcome1`, `Companyname1`)
and try it against *many* usernames, with a long pause between rounds. Because each account sees only
one or two attempts per lockout window, you stay under the lockout threshold while still landing on the
inevitable users who chose the common password. Spraying is the dominant *online* technique against
real directories (it is central to the AD modules, 17-19) precisely because it respects lockout policy.
Its defences are the same family as brute force — lockout, MFA, and detection of *one* password hitting
*many* accounts — plus banning the predictable seasonal/company passwords in the first place.

## Technique walkthroughs

> **Lab discipline.** Every command below runs inside your local range from the `kali` container, against
> the local `sshtarget.lab` / `webauth.lab` services and the **synthetic hashes in `/opt/hashes`**. Every
> password and hash is fabricated for this lab. Never aim any of these tools at a host you do not own.

### 1. Online brute force against SSH with hydra

You have a reachable SSH service and suspect weak credentials. `hydra` tries username/password
combinations over the real protocol:

```bash
# -L usernames file, -P passwords file, service://host
hydra -L /opt/wordlists/users.txt -P /opt/wordlists/wordlist.txt ssh://sshtarget.lab
```

```
# expected (values are lab constants):
[22][ssh] host: sshtarget.lab   login: operator   password: <recovered>
1 of 1 target successfully completed, 1 valid password found
```

Then *use* the credential — the whole point of an online attack is the access it buys:

```bash
ssh operator@sshtarget.lab        # enter the recovered password
cat /home/operator/flag.txt       # retrieve the protected value
```

Key flags: `-l`/`-L` single user / user list, `-p`/`-P` single password / list, `-t` parallel tasks
(keep it low — 4 — to avoid tripping the SSH server's own connection limits), `-f` stop at the first
valid pair, `-V` show each attempt. SSH is slow to brute by design (each attempt is a full key
exchange), so a *targeted* list beats a giant one every time.

### 2. Online brute force against an HTTP Basic-auth page

The same tool, a different module. HTTP Basic auth sends `Authorization: Basic base64(user:pass)`;
`hydra`'s `http-get` module tries combinations against a protected path:

```bash
# http-get module: the path to protect-test is the final argument
hydra -l admin -P /opt/wordlists/wordlist.txt webauth.lab http-get /
```

```
[80][http-get] host: webauth.lab   login: admin   password: <recovered>
```

Confirm by requesting the page with the found credential:

```bash
curl -s -u admin:<recovered> http://webauth.lab/ | grep FLAG
```

For HTML login *forms* (not Basic auth) you would use `http-post-form` with a failure string, e.g.
`hydra ... http-post-form "/login:user=^USER^&pass=^PASS^:F=Invalid"`. The `F=` marker is how hydra
tells a failed login from a success — getting it right is the whole trick with forms.

### 3. Identify a hash, then crack raw MD5 and NTLM

Before cracking, identify. Given a bare 32-hex string you confirm shape and consider context:

```bash
hashid d0199f51d2728db6011945145a1b607a     # lists candidates incl. MD5 and NTLM
```

**Raw MD5** (mode 0) — a web-app style hash:

```bash
hashcat -m 0 /opt/hashes/rawmd5.txt /opt/wordlists/wordlist.txt
hashcat -m 0 /opt/hashes/rawmd5.txt --show        # print cracked result
```

**NTLM** (mode 1000) — the Windows account-hash format you will dump in the AD modules. The provided
file is in **pwdump** format (`user:RID:LM:NT:::`); hashcat reads it directly and `--username` keeps the
names attached:

```bash
hashcat -m 1000 --username /opt/hashes/ntlm.txt /opt/wordlists/wordlist.txt
hashcat -m 1000 /opt/hashes/ntlm.txt --show
```

Same job in **john**, which auto-detects many formats but should be told explicitly:

```bash
john --format=nt --wordlist=/opt/wordlists/wordlist.txt /opt/hashes/ntlm.txt
john --format=nt --show /opt/hashes/ntlm.txt
```

`hashcat` writes cracked results to `~/.local/share/hashcat/hashcat.potfile`; `john` to `~/.john/john.pot`.
If a hash "won't crack again," it is already in the pot — use `--show`, or remove the pot entry.

### 4. Crack Linux shadow hashes: sha512crypt and md5crypt

A captured `/etc/shadow` holds `$id$salt$digest` entries. `$6$` is sha512crypt (slow, modern); `$1$` is
md5crypt (legacy). john reads a shadow file directly and auto-detects per line:

```bash
john --wordlist=/opt/wordlists/wordlist.txt /opt/hashes/shadow.txt
john --show /opt/hashes/shadow.txt
```

With hashcat you give it the raw hash field (strip `user:` and the trailing `:...` aging fields) and the
matching mode — `-m 1800` for `$6$`, `-m 500` for `$1$`:

```bash
# extract just the hash column for one account, then crack
cut -d: -f2 /opt/hashes/shadow.txt | grep '^\$6\$' > /tmp/sha512.txt
hashcat -m 1800 /tmp/sha512.txt /opt/wordlists/wordlist.txt
```

Note the *speed difference*: `$6$` is iterated, so even this tiny list runs noticeably slower than the
MD5/NTLM cracks above. That slowness is the defence working. One account in the file (`svc`) uses a long
random password absent from the wordlist and **will not crack** — recognising an uncrackable hash and
moving on is part of the skill, not a failure.

### 5. Wordlists + rules: crack a mutated password

`mutated_ntlm.txt` is the NTLM hash of a password built as *dictionary word + predictable tweak*. The
base word `summer` is in the wordlist, but the actual password is not — a plain dictionary run fails.
Rules bridge the gap by transforming each word before hashing.

A plain run (fails, as expected):

```bash
hashcat -m 1000 /opt/hashes/mutated_ntlm.txt /opt/wordlists/wordlist.txt      # Exhausted, no crack
```

Try hashcat's shipped rules, which encode thousands of common mutations:

```bash
hashcat -m 1000 /opt/hashes/mutated_ntlm.txt /opt/wordlists/wordlist.txt \
        -r /usr/share/hashcat/rules/best64.rule
```

If the exact mutation is not in a shipped rule, **write one**. Each hashcat rule is a line of
transforms applied left to right. To turn `summer` into `Summer2024!`: capitalise the first letter
(`c`), then append the characters `2 0 2 4 !`:

```bash
echo 'c $2 $0 $2 $4 $!' > /tmp/mine.rule
hashcat -m 1000 /opt/hashes/mutated_ntlm.txt /opt/wordlists/wordlist.txt -r /tmp/mine.rule
hashcat -m 1000 /opt/hashes/mutated_ntlm.txt --show
```

The same idea in john, using its `--rules` engine or a custom rule in `john.conf`:

```bash
john --format=nt --wordlist=/opt/wordlists/wordlist.txt --rules=Jumbo /opt/hashes/mutated_ntlm.txt
```

Rules are the single highest-return technique against human passwords: `rockyou.txt` + a good rule set
(`best64`, `rockyou-30000`, `dive`) cracks the large majority of real-world hashes that a bare
dictionary misses.

### 6. Crack a password-protected ZIP

Office files, ZIP/RAR archives, KeePass databases and PDFs all protect content with a
password-derived key. The `*2john` helpers extract a crackable representation of that key:

```bash
zip2john /opt/hashes/secret.zip > /tmp/zip.hash      # extract the ZIP's hash
john --wordlist=/opt/wordlists/wordlist.txt /tmp/zip.hash
john --show /tmp/zip.hash
```

With the recovered password, open the archive and read the protected value:

```bash
mkdir /tmp/out && cd /tmp/out
unzip -P <recovered> /opt/hashes/secret.zip && cat vault_notes.txt
```

hashcat cracks the same artifact with the PKZIP modes (`-m 17200`/`17210` depending on the ZIP's
compression/encryption). The exact same workflow applies to other formats with their own helpers:
`office2john` (Word/Excel), `keepass2john` (**KeePass** `.kdbx` → hashcat `-m 13400`), `pdf2john`,
`rar2john`, `ssh2john` (encrypted private keys). The pattern never changes: **`<format>2john` extracts a
hash, then you crack that hash like any other.**

## Tools reference

| Tool | Role | One-line example |
|------|------|------------------|
| `hydra` | Online brute force / spray against live services | `hydra -L users.txt -P pw.txt ssh://host` |
| `hashcat` | GPU/CPU offline cracker; `-m` selects the hash mode | `hashcat -m 1000 ntlm.txt rockyou.txt -r best64.rule` |
| `john` (John the Ripper, jumbo) | Offline cracker; auto-detects, reads shadow directly | `john --wordlist=rockyou.txt shadow.txt` |
| `hashid` / `hash-identifier` | Suggest candidate hash types from structure | `hashid '$6$...'` |
| `zip2john` / `office2john` / `keepass2john` / `ssh2john` | Extract a crackable hash from a protected file | `zip2john secret.zip > zip.hash` |
| `unshadow` | Merge `passwd`+`shadow` into john's input format | `unshadow passwd shadow > creds.txt` |
| `crunch` / mask (`-a 3`) | Generate a wordlist / brute a known-structure keyspace | `hashcat -a 3 -m 0 h.txt '?u?l?l?l?d?d'` |
| `--show` / potfile | Reprint already-cracked results | `hashcat -m 1000 ntlm.txt --show` |

## Common pitfalls

- **Wrong hash mode = silent failure.** Running NTLM (`-m 1000`) data through raw-MD5 (`-m 0`) or vice
  versa just never cracks — no error. The bare 32-hex ambiguity bites here. Identify by context, and if
  a crack "exhausts" on known-weak input, suspect the mode first.
- **Treating a slow hash like a fast one.** Firing `rockyou.txt` + `dive.rule` at a bcrypt/sha512crypt
  hash can run for days and never finish, because the per-guess cost is enormous. Against slow hashes you
  must use *small, targeted* lists and good rules, not brute volume.
- **The potfile "already cracked" surprise.** A second run prints nothing because the result is cached in
  `hashcat.potfile`/`john.pot`. Use `--show`, or delete the pot entry to re-crack. Beginners often think
  the tool broke.
- **Online brute force with a giant list.** Pointing `hydra` at a service with a 14M-word list is
  pointless: it is too slow, trips lockout, and floods logs. Online = *few, targeted* guesses or a
  spray; offline is where volume belongs.
- **Too many hydra threads.** High `-t` against SSH causes connection resets and false negatives — the
  server throttles you and hydra records failures for passwords that are actually correct. Keep `-t 4`
  for SSH.
- **Forgetting the salt/format fields.** Feeding hashcat a full `user:RID:lm:nt:::` line without
  `--username`, or a `$6$...:19850:0:...` shadow line with the aging fields still attached, makes the
  parser reject or mis-handle it. Give hashcat the hash field; give john the shadow line (it copes).
- **Form login vs. Basic auth.** `http-get`/`http-head` are for HTTP Basic/Digest auth; HTML login forms
  need `http-post-form` with a correct `F=` failure string. Mixing them yields "every password works" or
  "none do."
- **Assuming every hash is crackable.** Strong, random, high-entropy passwords on a slow hash simply will
  not fall to a wordlist. Recognise the dead end (the lab's `svc` account) and spend your time elsewhere.

## Detection and mitigation

Password attacks fail when either the *guessing* is stopped (online) or the *economics* are broken
(offline). Map each control to the technique it defeats.

**Stop online brute force and spraying.**
- **Account lockout / throttling.** Lock or exponentially delay after a small number of failures
  (e.g. 5-10) within a window. This is the single control that makes classic online brute force
  unworkable. Pair it with detection so lockouts themselves raise an alert rather than only annoying
  users. Note lockout can enable *denial of service* (lock everyone out), so throttling/temporary
  lockout with monitoring is often preferred over hard permanent lockout.
- **Defeat spraying specifically.** Lockout alone does *not* stop a well-paced spray (one guess per
  account per window). Add: **MFA** (a cracked/guessed password is not enough), **banned-password lists**
  that forbid the seasonal/company/`Welcome1`-class passwords sprays rely on, and **detection of one
  source or one password hitting many accounts** in a short time.
- **Rate-limit and shield the service.** Fail2ban-style IP blocking on repeated failures, SSH key-only
  auth (`PasswordAuthentication no`), CAPTCHA/progressive delays on web logins, and network exposure
  limits (VPN/allow-list, not internet-facing admin panels).

**Break offline cracking economics.**
- **Hash with a slow, salted, iterated algorithm.** Use **bcrypt, scrypt, Argon2id, or PBKDF2** with a
  high work factor — never raw MD5/SHA-1/SHA-256/NTLM for stored passwords. A unique per-user salt
  defeats rainbow tables and precomputation; the work factor turns a billion-guess-per-second attack into
  a few thousand, which is the difference between minutes and millennia on a strong password.
- **Enforce length and entropy, ban known-bad.** Length beats complexity: a long passphrase defeats both
  masks and most rules. Screen new passwords against breach corpora (e.g. Have I Been Pwned's
  k-anonymity API) so leaked passwords can never be set.
- **Protect the hashes in the first place.** Most offline cracking starts with a hash the attacker should
  never have had — from SQL injection, a `secretsdump`, a readable `/etc/shadow`, or a leaked backup.
  Least-privilege, patching, and database/file hardening keep the hashes out of reach, which is the real
  first line of defence.

**Monitor and detect (the telemetry each attack leaves).**
- **Online:** Windows **4625** (failed logon) bursts, **4740** (account lockout); Linux
  `/var/log/auth.log` "Failed password" / "Invalid user" floods and PAM lockouts; web-server 401/403
  spikes from one source or against one path. **Spray signature:** many *distinct* accounts each with a
  few failures from one source, or one password value across many accounts.
- **Successful guess after failures:** a **4624**/accepted login immediately following a run of failures
  from the same source is the tell that a brute force *worked* — the highest-value alert.
- **Offline cracking** happens on the attacker's own hardware and is invisible to you; you detect its
  *precondition* instead — the hash theft (abnormal DB reads, `secretsdump`/LSASS access, shadow-file
  reads) — and you detect its *use* via the anomalous logins that follow.

Relevant MITRE ATT&CK techniques: **T1110.001** (Brute Force: Password Guessing), **T1110.002** (Password
Cracking), **T1110.003** (Password Spraying), **T1110.004** (Credential Stuffing), **T1003** (OS
Credential Dumping), **T1555** (Credentials from Password Stores).

## Key takeaways

- There are two distinct games: **online** (guess against a live service — slow, noisy, bounded by
  lockout) and **offline** (guess against a captured hash — fast, silent, bounded only by hardware and
  the hash's slowness). Choose by what you hold and what you can reach.
- A password's real strength is **the cost of testing one guess**. Fast unsalted hashes (MD5, NTLM) fall
  in seconds; slow salted iterated hashes (bcrypt, sha512crypt, Argon2) are the defence.
- **Identify the hash before you attack it.** The `$id$` prefix and length tell you the format; the bare
  32-hex MD5/NTLM ambiguity is resolved by context, not by the tool.
- The attack ladder is **wordlist → wordlist + rules → mask**. **Rules** — modelling how humans mutate a
  base word — are the highest-return technique against real passwords.
- **Password spraying** (one common password, many users, paced under lockout) is the dominant online
  technique against directories; it is defeated by MFA and banned-password lists, not lockout alone.
- Protected files (ZIP, Office, KeePass, SSH keys) are just another hash: `<format>2john` extracts it,
  then crack it like anything else.
- Defence is lockout + MFA + banned-password lists online, slow salted hashing + hash-theft prevention
  offline, and detection of failure bursts and spray signatures throughout.

## Further reading

- MITRE ATT&CK: [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) and its sub-techniques
  (.001 guessing, .002 cracking, .003 spraying, .004 stuffing);
  [T1003 OS Credential Dumping](https://attack.mitre.org/techniques/T1003/).
- OWASP: *Authentication Cheat Sheet* and *Password Storage Cheat Sheet* (cheatsheetseries.owasp.org) —
  the authoritative guidance on lockout, MFA, and slow salted hashing (Argon2id/bcrypt/scrypt/PBKDF2).
- NIST SP 800-63B, *Digital Identity Guidelines — Authentication* (length over complexity, breached-
  password screening, lockout guidance).
- hashcat wiki: *hashcat Frequently Asked Questions*, the `-m` hash-mode reference, and the
  *rule-based attack* documentation (hashcat.net/wiki).
- Openwall: *John the Ripper* documentation and the community "jumbo" format list (`*2john` tools).
- Troy Hunt / *Have I Been Pwned* *Pwned Passwords* k-anonymity API, for breached-password screening.

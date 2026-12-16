# Lab: Password Attacks — online brute force and offline cracking (local & legal only)

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 12 · Level 200 (OSCP)

## Goal

Run both halves of password attacking — **online** (guess against a live service) and **offline**
(crack a captured hash) — entirely on a **local Docker range you own**. You will brute-force a local
SSH server and a local HTTP Basic-auth page with `hydra`, identify and crack synthetic hashes (raw MD5,
NTLM, sha512crypt/md5crypt shadow entries, a password-protected ZIP) with `hashcat` and `john`, and
write a rule that cracks a mutated password a plain dictionary misses. Each exercise has a measurable
success condition: a recovered password, a retrieved flag, or a cracked plaintext.

> **Legal / safety boundary.** Every target in this lab runs in a container on an **isolated private
> bridge** and is bound to **loopback only**. Every password and hash is **synthetic**, generated for
> this lab. Online brute force against any system you do not own is illegal and trivially detected — the
> targets are local precisely so you can practise freely. Never point `hydra`, `hashcat`, `john` or any
> other tool in this lab at a third-party host, a public IP, a cloud login, or any system you do not own.

## Requirements

- **Docker** with the Compose plugin (Docker Desktop 4.x, or Docker Engine + `docker compose`). ~2 GB
  free RAM and a few GB of disk for images.
- Network access **once**, to pull the pinned images (`kalilinux/kali-rolling:latest`,
  `nginx:1.27.3-alpine`, `debian:12.8-slim`) and to `apt-get install` the cracking tools inside Kali the
  first time. After that the range runs offline.
- No GPU required. `hashcat` runs CPU-only in the container (it prints a device warning; add `--force`
  if it refuses). `john` is CPU-native. All lab hashes are tiny and crack in seconds either way.
- A text editor on your host for your deliverable, `passwords.md`, where you record every recovered
  credential/flag and the exact command that produced it.

## Pinning / reproducibility

- `nginx:1.27.3-alpine` and `debian:12.8-slim` are pinned tags.
- `kalilinux/kali-rolling:latest` is a rolling tag; for an exact run record its digest with
  `docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest` and pin that.
- The SSH target is **built** from `./targets/ssh/Dockerfile` (Debian + OpenSSH, one synthetic user).
- Provided material (read-only in Kali at `/opt/hashes` and `/opt/wordlists`): `ntlm.txt`,
  `mutated_ntlm.txt`, `rawmd5.txt`, `shadow.txt`, `secret.zip`, `wordlist.txt`, `users.txt`.

## Network diagram

```
   Docker host
   +----------------------------------------------------------------------------+
   |  private bridge  pen200-m12-passwords   (no internet needed after setup)    |
   |                                                                             |
   |   +------------------------+        +----------------------------------+    |
   |   | kali  (attacker)       |        | sshtarget.lab : 22  (OpenSSH)    |    |
   |   | hashcat/john/hydra     | -----> |   user operator / weak password  |    |
   |   | /opt/hashes    (ro)    |  brute |   /home/operator/flag.txt        |    |
   |   | /opt/wordlists (ro)    |        +----------------------------------+    |
   |   +------------------------+        +----------------------------------+    |
   |              |              -----> | webauth.lab : 80  (nginx + Basic)|    |
   |              |               brute |   user admin / weak password     |    |
   |              |                     |   protected page -> FLAG{...}     |    |
   |              |                     +----------------------------------+    |
   |                                                                             |
   |  Host ports (LOOPBACK ONLY):  127.0.0.1:2222 -> ssh   127.0.0.1:8088 -> web |
   |  In scope: these containers ONLY. No bridged adapter. No external targets.  |
   +----------------------------------------------------------------------------+
```

## Setup

1. Bring the range up from this `lab/` directory:
   ```bash
   ./setup.sh           # builds the SSH target, pulls pinned images, starts all three
   docker compose ps    # confirm kali, sshtarget, webauth are up
   ```
2. Enter the attacker and install the tooling (one-time, needs network):
   ```bash
   docker exec -it pen200-m12-kali bash
   apt-get update && apt-get install -y hashcat john hydra ncat openssh-client hashid
   ```
3. Confirm you can see the provided material and reach the targets from Kali:
   ```bash
   ls /opt/hashes /opt/wordlists
   nc -vz sshtarget.lab 22
   curl -s -o /dev/null -w '%{http_code}\n' http://webauth.lab/     # expect 401 (auth required)
   ```
4. Record your working notes in `passwords.md` on the host as you go.

Do the exercises in order; each builds on the last, and Exercise 7 chains the skills. Record every
recovered credential, cracked plaintext and flag — with the exact command — in `passwords.md`. Do not
read `answers/` until you have attempted all of them. "Success condition" is how you know you are done.

## Exercises

### Exercise 1 — Online brute force: SSH

Using `hydra` and the provided lists, recover the password for a valid SSH user on `sshtarget.lab`, then
log in and retrieve the protected flag. Keep the thread count low (SSH throttles aggressive clients).

- **Success condition:** `passwords.md` records the recovered `username:password` for the SSH service and
  the contents of `/home/operator/flag.txt` (a `FLAG{...}` string) retrieved over an actual SSH login —
  plus the exact `hydra` command and the thread count you used.

### Exercise 2 — Online brute force: HTTP Basic auth

The page at `http://webauth.lab/` returns `401` until you authenticate. Use `hydra`'s HTTP module to
recover the `admin` password, then fetch the protected page and read its flag.

- **Success condition:** `passwords.md` records the recovered `admin` password, the `hydra` command and
  module you used, and the `FLAG{...}` string from the protected page (retrieved with `curl -u`).

### Exercise 3 — Identify and crack: raw MD5 and NTLM

`/opt/hashes/rawmd5.txt` holds one bare 32-hex digest; `/opt/hashes/ntlm.txt` holds three NTLM hashes in
pwdump format. First *identify* each (note the MD5/NTLM ambiguity and how you resolve it), then crack
them with the correct mode in `hashcat` (and verify with `john`).

- **Success condition:** `passwords.md` records (a) the plaintext of the raw-MD5 hash and the hashcat
  mode used, (b) the plaintext for each of the three NTLM accounts with their usernames, and (c) one
  sentence on why a bare 32-hex string is ambiguous and how you decided which algorithm it was.

### Exercise 4 — Crack Linux shadow hashes

`/opt/hashes/shadow.txt` is a synthetic `/etc/shadow` with three accounts: one sha512crypt (`$6$`), one
md5crypt (`$1$`), and one with a strong random password. Crack what is crackable with the provided
wordlist using `john` (and reproduce one with `hashcat`, choosing the right `-m`).

- **Success condition:** `passwords.md` records the cracked `username:plaintext` for the two weak
  accounts, the format/mode for each (`$6$` → sha512crypt / `-m 1800`; `$1$` → md5crypt / `-m 500`), and
  an explicit note that the third account **did not crack** and why that is expected (strong password +
  slow hash), not a tooling failure.

### Exercise 5 — Wordlists and rules: crack a mutated password

`/opt/hashes/mutated_ntlm.txt` is the NTLM hash of a password that is a **dictionary word plus a
predictable tweak**. A plain dictionary run against it fails. Confirm that failure, then crack it — first
try a shipped rule set, and if that misses, **write your own rule** that produces the exact mutation.
The base word is present in `/opt/wordlists/wordlist.txt`.

- **Success condition:** `passwords.md` records (a) evidence the plain dictionary run exhausted without a
  crack, (b) the recovered plaintext, and (c) the rule you used — either the shipped rule file that
  worked, or the custom hashcat rule line you wrote and why each transform in it is there.

### Exercise 6 — Crack a password-protected ZIP

`/opt/hashes/secret.zip` is encrypted. Extract its hash with `zip2john`, crack it with the provided
wordlist, then open the archive and read the protected file inside.

- **Success condition:** `passwords.md` records the recovered ZIP password, the `zip2john` + `john`
  commands, and the `FLAG{...}` string from the file extracted out of the archive. Add one line naming
  the equivalent helper you would use for a KeePass `.kdbx`, an Office doc, and an encrypted SSH key.

### Exercise 7 — Capstone: pick the right attack end to end

Treat this as a mini-engagement. You are handed two artifacts and one reachable service:
(a) the NTLM file from Exercise 3, (b) the shadow file from Exercise 4, and (c) the live `webauth.lab`
login. For **each**, state in `passwords.md` *before you run anything* whether it calls for an online or
offline attack and why, then execute it, then record the result. Finish with a short defensive note:
for the fastest-cracking hash and for the online login, name the one control that would have stopped
you and map it to the technique it breaks.

- **Success condition:** `passwords.md` contains, for all three artifacts: your online/offline
  classification with a one-line justification (hash in hand → offline; reachable login → online), the
  command run, and the recovered secret. Plus a closing table mapping at least two controls (e.g. slow
  salted hashing, account lockout, MFA, banned-password list) to the exact technique each defeats.

## Teardown

1. Exit the Kali shell (`exit`).
2. Stop and remove the containers and the private network:
   ```bash
   ./teardown.sh            # or: docker compose down
   ./teardown.sh --purge    # also delete the pulled/built images
   ```
3. Delete any scratch files you created inside Kali (`/tmp/*.hash`, `/tmp/out`). The provided
   `hashes/`, `wordlists/` and `targets/` files live in the repo and are untouched by teardown. Nothing
   in this lab should ever be run again outside it.

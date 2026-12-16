# Insecure Direct Object Referencing

Course: WEB-200 (Web Attacks with Kali Linux) · Module 12 · Level 200 (OSWA)

> An **Insecure Direct Object Reference (IDOR)** is what you get when an application exposes a
> reference to an internal object — a database row id, a filename, a document key — directly in a
> request, and then **fails to check, on that request, that the authenticated user is actually
> allowed to act on that object**. The attacker changes the reference (`/api/notes/7` →
> `/api/notes/1`) and the server, seeing a valid session, hands back somebody else's data. IDOR is
> not its own OWASP category; it is the textbook example of **A01:2021 — Broken Access Control**,
> specifically a *missing object-level authorization* check. The reference itself (sequential,
> UUID, encoded, hashed) is almost beside the point: the bug is the absent check, and this module
> hammers that distinction because it is the single most common way learners mis-diagnose and
> mis-fix IDOR. This is the last vulnerability-class module before the capstone (Module 13), and
> access-control flaws show up in nearly every real assessment, so the methodology here — **prove
> cross-account access with two accounts you control** — is one you will reuse constantly. The lab
> is one tiny, pinned, intentionally vulnerable Flask app in Docker, bound to `localhost`, with
> per-user planted secrets and an admin object, so every technique runs against a target you own.
> Everything offensive is paired with the defence that stops it.

## Learning objectives

By the end of this module you can:

1. Define IDOR precisely as a **missing object-level authorization** check and place it inside
   **OWASP A01 Broken Access Control**, distinguishing it from authentication flaws and from
   function-level (vertical) access-control flaws.
2. Classify the **reference types** you will meet — sequential/numeric ids, UUIDs/GUIDs, filenames,
   and hashed/encoded ids (base64, hex) — and explain why *unpredictability is not authorization*.
3. Separate **horizontal** privilege escalation (another user at your level) from **vertical**
   escalation (reaching a higher-privileged user's objects or an admin-only function), and recognise
   both read-side and write-side impact.
4. Run the **discovery methodology**: identify object identifiers in URLs, query/body parameters,
   JSON, and headers; map multi-account behaviour by diffing two accounts you own; fuzz/enumerate
   ids; and spot where the authorization check *should* be but isn't.
5. Exploit IDOR in its **common locations** — REST paths, API endpoints, export/download features —
   and chain it with **mass-assignment-adjacent** flaws to escalate your own privileges.
6. Specify the **defences** that actually stop it — enforce object-level authorization server-side on
   every request, deny-by-default, indirect reference maps — and detect ID-enumeration in logs.

## Background

### IDOR is a symptom of Broken Access Control

Every request to a protected resource must answer two independent questions:

```
  1. AUTHENTICATION  — "who are you?"        (session cookie / token valid?)
  2. AUTHORIZATION   — "are you allowed to   (does THIS user own / may act on
                        touch THIS object?"   THIS specific object?)
```

A huge number of applications get (1) right and (2) wrong. They verify the session is valid, then
trust whatever object id the request names. That is IDOR. The reference is "direct" because it
points straight at an internal object; it is "insecure" because no authorization gate sits in front
of it.

```
  Attacker (logged in as user 7)
        │  GET /api/notes/1          <-- id belongs to user 1, not 7
        ▼
  ┌──────────────────────────────────────────────┐
  │  Server                                        │
  │   session valid?  YES  ────────────┐           │
  │                                     │ no check  │
  │   notes[1] owner == session user? ──X (MISSING) │
  │                                     │           │
  │   return notes[1]  ◄────────────────┘           │
  └──────────────────────────────────────────────┘
        │  200 OK  { "owner_id": 1, "body": "...secret..." }
        ▼  attacker reads user 1's private note
```

### Where IDOR sits among the module's siblings

- It is **not injection.** SQLi (Module 06) and command injection (Module 11) break out of a data
  context into a code/query context. IDOR injects nothing — it sends a perfectly well-formed
  request for an object that happens not to be yours.
- It is **not directory traversal** (Module 07), though they rhyme. Traversal abuses a *filesystem
  path* to escape a directory; IDOR abuses an *application object id* to escape your own data set.
  A download feature can have both: traversal (`?file=../../etc/passwd`) and IDOR
  (`?invoice=1003` for someone else's invoice). Name which one you found.
- It overlaps **broken function-level access control** (missing a `role == admin` check on an
  admin-only endpoint). Strictly, object-level IDOR and function-level are two sub-classes of A01;
  both are "the server forgot to check authorization," and this module treats them together because
  you hunt them the same way.

### Reference types — and why the type almost never matters

| Reference | Example | Why it alone is not a control |
|-----------|---------|-------------------------------|
| Sequential / numeric | `/orders/1042` | Trivially enumerable: `1041`, `1043`, … |
| UUID / GUID | `/orders/3f2a…` | Unpredictable, but **leaks**: in other API responses, emails, logs, referrer headers, autocomplete. Once you have one, there is still no ownership check. |
| Filename | `?doc=invoice_2024.pdf` | Guessable patterns; also overlaps traversal. |
| Hashed / encoded | `/doc/ZG9jOjc` (base64 `doc:7`) | **Encoding is not encryption and not authorization.** Decode it, change it, re-encode it. Hashes of sequential ids (e.g. `md5(id)`) are precomputable. |

The crucial mental model: **making an id hard to guess is at best a speed bump, never a fix.** A
UUID raises the cost of *discovery*; it does nothing about *authorization*. The fix is always the
same — check ownership on the server, on every request — regardless of how pretty the id looks. The
lab deliberately includes a base64 "opaque" reference so you internalise this.

### Horizontal vs vertical

```
          role / privilege level
          ▲
   admin  │   [admin objects]  ◄── VERTICAL escalation (user -> admin object/function)
          │        ▲
   user   │   [user A] ──► [user B]   HORIZONTAL (same level, different owner)
          └──────────────────────────────────────────►  owner
```

- **Horizontal:** user 7 reads/edits user 8's objects. Impact: mass data exposure, tampering.
- **Vertical:** a normal user reaches an admin-only object or function (missing role check), or
  escalates their own role. Impact: full administrative takeover.

Both read (confidentiality) and write (integrity) matter: a `GET` IDOR leaks data; a `POST`/`PUT`/
`DELETE` IDOR lets you modify or destroy another user's object.

## Technique walkthroughs

The lab app is **Acme Teamspace** at `http://127.0.0.1:8080` — a JSON API with notes, invoices,
documents, a profile-update endpoint, and two admin endpoints. Seeded users `alice`(1), `bob`(2),
`carol`(3), `dave`(4), `erin`(5), `admin`(1000). You will **register two accounts of your own** and
use them to prove the missing check.

### 1. Discovery — find the object identifiers

**What.** Enumerate every place a request names an internal object, across all five channels:

```
URL path       /api/notes/7          /api/invoices/1003
Query string   ?doc=report.pdf       ?userId=42
Request body   {"account_id": 42}    form field invoice=1003
JSON fields    "owner_id":1  "document_ref":"ZG9jOjc"
Headers        X-User-Id: 42   a bearer/JWT sub claim
```

**Why it works.** You cannot tamper with an identifier you have not spotted. Proxy your own traffic
through **Burp** or **ZAP**, click through every feature as an authenticated user, and read the
sitemap/HTTP history for anything that looks like an id, a key, or a filename — including ids that
appear only in **response bodies** (like `owner_id` and `document_ref`), which tell you the object
model and hand you references to other objects.

**Commands.** Register and log in, then look at what you legitimately hold:

```bash
curl -s -c a.txt -d 'username=attacker1&password=pw' http://127.0.0.1:8080/register -o /dev/null
curl -s -c b.txt -d 'username=attacker2&password=pw' http://127.0.0.1:8080/register -o /dev/null
curl -s -b a.txt http://127.0.0.1:8080/api/me
# {"id":6,"username":"attacker1","role":"user",...}
```

Registering two accounts is the key move: account A sees note id 6, account B sees note id 7. That
one-apart pattern tells you the id space is **sequential and shared**, so lower ids belong to other
users — your first, strongest signal of an IDOR.

### 2. Horizontal access — prove cross-account read with two accounts

**What.** From account A's session, request an object A does not own and confirm the server returns
it. **Why it works.** The handler checks the session but not `object.owner_id == session.user`.

**The two-account methodology (use this in every real engagement):**

1. Create account A and account B that you fully control.
2. As A, record the request for one of A's objects (e.g. `GET /api/notes/6`).
3. **Replay that exact request, swapping only the id to one of B's** (`/api/notes/7`). If you get
   B's data back while authenticated as A, you have *proved* the authorization check is missing —
   with zero ambiguity and no reliance on luck, because you own both sides and can verify the data.
4. Only then pivot to real victims' ids (the seeded users).

```bash
curl -s -b a.txt http://127.0.0.1:8080/api/notes/7   # B's private note, as A -> cross-account read
curl -s -b a.txt http://127.0.0.1:8080/api/notes/1   # alice's private note -> real victim data
# {"id":1,"owner_id":1,"body":"...FLAG1: IDOR-LAB{h0riz0ntal_n0te_read}"}
```

The two-account proof is what turns "this looks odd" into a reported finding. It also protects you
legally and operationally: you demonstrate the flaw entirely on accounts you own before touching any
other data.

### 3. Enumeration — harvest a sequential range

**What.** Loop the id space and collect every object the server returns. **Why it works.** Sequential
ids + missing check = the whole table is one `for` loop away.

```bash
for i in $(seq 1001 1010); do
  echo -n "invoice $i: "
  curl -s -b a.txt http://127.0.0.1:8080/api/invoices/$i
  echo
done
```

Note the lab's invoices start at **1001**, not 1 — enumerate the range you actually *observe* in
traffic, do not assume it begins at 1. In Burp, the same job is **Intruder** with a numeric payload
over the id position; `ffuf -w <(seq 1001 2000) -u http://127.0.0.1:8080/api/invoices/FUZZ -b
'session=...' -mc 200` does it from the CLI. Measurable impact: you pull every customer's invoice
(amounts, clients, memos) — a bulk confidentiality breach from one endpoint.

### 4. Vertical escalation — an admin object / function

Two flavours appear in the lab, and you should name which you found:

**(a) Broken function-level access control.** `/api/admin/audit` is meant for admins but only checks
that *someone* is logged in — it never checks the role. Any user reaches it:

```bash
curl -s -b a.txt http://127.0.0.1:8080/api/admin/audit
# {"log":[...],"flag":"IDOR-LAB{br0ken_funct10n_level}"}
```

**(b) Mass-assignment-adjacent self-escalation.** The profile update `POST /api/account` blindly
copies caller-supplied JSON onto the account object, **including the `role` field**. The correctly
guarded `/api/admin/users` (it *does* check `role == admin`) is unreachable as a user — until you
simply grant yourself the role:

```bash
curl -s -b a.txt http://127.0.0.1:8080/api/admin/users          # 403 forbidden (this one checks!)
curl -s -b a.txt -H 'Content-Type: application/json' \
     -d '{"role":"admin"}' http://127.0.0.1:8080/api/account     # mass-assign role -> admin
curl -s -b a.txt http://127.0.0.1:8080/api/admin/users           # now 200 + IDOR-LAB{mass_ass1gn_t0_adm1n}
```

This is the deliberate contrast: an endpoint with a *correct* access check is still defeated, not by
breaking that check, but by exploiting a **different** missing one (the update endpoint let you
change a field — `role` — you should never control). Access control is only as strong as the
weakest write path into the attributes it depends on.

### 5. Encoded / UUID references — opaque is not authorized

**What.** Dereference an object whose reference *looks* unguessable. **Why it works.** The reference
is reversible and there is still no ownership check.

The lab's documents are addressed by a base64 token that decodes to `doc:<n>`. Decode one you
legitimately hold (invoices expose a `document_ref`), learn the scheme, forge the rest:

```bash
echo -n 'ZG9jOjI' | base64 -d ; echo       # -> doc:2   (reversible!)
echo -n 'doc:7' | base64                     # -> ZG9jOjc  (forge the admin doc)
curl -s -b a.txt http://127.0.0.1:8080/api/documents/ZG9jOjc
# {...,"content":"...FLAG4: IDOR-LAB{0paqu3_ref_1s_n0t_authz}"}
```

If these were true UUIDs you could not forge them — but you would still **harvest** them: UUIDs leak
constantly in other API responses, emails, `Referer` headers, server logs, and autocomplete. Once
you hold a victim's UUID (from any of those), the missing authorization check lets you use it. The
UUID bought the app *discovery resistance*, not *access control*.

### 6. Write-side IDOR — tampering, not just reading

The same endpoint that reads a note by id also **updates** it by id, again with no ownership check:

```bash
curl -s -b b.txt -H 'Content-Type: application/json' \
     -d '{"body":"edited by someone who is not the owner"}' \
     http://127.0.0.1:8080/api/notes/1       # attacker2 overwrites alice's note
```

Read IDOR is a confidentiality breach; write IDOR is an **integrity** breach — modify balances,
reassign ownership, flip a `is_paid` flag, delete another user's record. Always test the unsafe
verbs (`POST`/`PUT`/`PATCH`/`DELETE`), not just `GET`.

## Tools reference

| Tool | Role in IDOR testing | One-line example |
|------|----------------------|------------------|
| **Burp Suite** | Proxy to spot ids; **Repeater** to swap one id; **Intruder** to enumerate a range; **Comparer** to diff two accounts' responses | Send request to Intruder, mark the id, payload type *Numbers* 1–2000 |
| **OWASP ZAP** | Free proxy alternative; *Forced Browse* / fuzzer | Fuzz the id position with a numeric sequence |
| **`curl`** | Scripted replay with a captured session cookie | `curl -b a.txt http://127.0.0.1:8080/api/notes/1` |
| **`ffuf`** | Fast enumeration of an id position | `ffuf -w <(seq 1 5000) -u http://.../api/invoices/FUZZ -b 'session=…' -mc 200` |
| **`base64` / CyberChef / Burp Decoder** | Reverse encoded references | `echo -n ZG9jOjc \| base64 -d` → `doc:7` |
| **`jq`** | Pull `owner_id`/ids out of JSON responses at scale | `curl … \| jq '.owner_id'` |
| **Autorize (Burp ext.) / AuthMatrix** | Automate the two-account check: replay user A's requests with user B's session and flag any `200` | Configure A's and B's cookies; browse as A; watch for "authz bypass" |

Key move with Autorize/AuthMatrix: it operationalises the two-account methodology — every request you
make as the high-privilege session is automatically replayed as the low-privilege one, and anything
that still succeeds is a candidate IDOR.

## Common pitfalls

- **Confusing authentication with authorization.** "I had to log in, so it must be access-controlled"
  is exactly the mistake the vulnerable app makes. Logging in answers *who*, not *what you may touch*.
- **Trusting unpredictable ids.** A UUID/hash is not a fix; report the missing check, and look for
  where the "unguessable" id *leaks* (other responses, emails, logs, `Referer`).
- **Only testing `GET`.** Half the impact (and often the worse half) is write-side. Test
  `POST`/`PUT`/`PATCH`/`DELETE` on object ids too.
- **Only testing the URL path.** Ids also ride in query strings, request bodies, JSON, cookies, and
  custom headers (`X-User-Id`). Tamper with all of them.
- **Not controlling two accounts.** A single account leaves you guessing whether a `200` is "yours"
  or a real bypass. Two accounts remove all doubt — and keep you testing only your own data until the
  flaw is proven.
- **Assuming the id range starts at 1.** Enumerate the range you *observe* (the lab's invoices start
  at 1001). Also watch for gaps and non-sequential admin ids.
- **Stopping at "it returned data."** Tie each finding to impact: *whose* data, how much (enumeration
  count), read vs write, horizontal vs vertical. That is what goes in the report.
- **Mislabelling the bug.** Decide: object-level IDOR vs broken function-level vs mass assignment.
  They are fixed in different places; a vague label produces a wrong fix.

## Detection and mitigation

IDOR is an *absence* — a missing check — so the fixes are about guaranteeing the check always runs,
and detection is about spotting the enumeration that probes for the gap.

### Mitigation (in priority order)

1. **Enforce object-level authorization on the server, on every request.** For every object the
   request names, verify the authenticated principal is allowed to perform the requested action on
   *that specific object* before doing anything. Scope the query to the user wherever possible:
   `SELECT * FROM notes WHERE id = ? AND owner_id = ?` — if it returns nothing, it was never theirs.
   Never scope only by the id the client supplied.
2. **Deny by default.** Access control fails *closed*: no explicit grant ⇒ `403`. New endpoints
   inherit denial, not openness. Centralise the check (a policy layer / middleware / decorator) so a
   developer cannot ship a new object route that simply forgot to call it — the vulnerable lab's bug
   is precisely a per-route check that was omitted.
3. **Check function-level (role) access too, and separately.** An admin endpoint must verify
   `role == admin`, not merely "logged in." Object-level and function-level checks are independent;
   you need both.
4. **Bind mutable fields explicitly; never mass-assign trust-bearing attributes.** Allowlist which
   fields an update may touch (`email`, `display_name`) and *exclude* `role`, `owner_id`, `is_admin`,
   `balance`, `account_id`. The role must only change through a privileged, separately authorized
   path. This closes the escalation chained in walkthrough 4(b).
5. **Use indirect reference maps where it helps.** Expose a per-session handle (`1`, `2`, `3` that
   map, server-side, to *this user's* object ids) instead of the global id. This is defence in depth
   and reduces leakage — but it is **not a substitute** for the ownership check.
6. **Do not rely on unpredictable ids alone.** UUIDs/GUIDs are good hygiene (less leakage, no
   enumeration) and you should prefer them to sequential ids — but always behind a real authorization
   check. "It's a UUID" is never the control.
7. **Automate access-control testing in CI.** For each object endpoint, assert that user B gets `403`
   (or `404`) for user A's object, for every verb. Tools like **Burp Autorize** / **AuthMatrix** do
   this interactively; encode the same assertions as regression tests so a future refactor cannot
   silently drop a check.
8. **Prefer `404` to `403` for cross-owner reads** where disclosure of existence is itself sensitive,
   so attackers cannot even map which ids exist. (Secondary to actually enforcing the check.)

### Detection — log and anomaly signatures for ID enumeration

- **Sequential-access bursts:** one session requesting many distinct object ids in a short window
  (e.g. `/api/invoices/1001,1002,1003,…`), especially monotonically increasing/decreasing. This is
  the fingerprint of an Intruder/`ffuf` enumeration.
- **High authorization-failure rate per principal:** a spike of `403`/`404` on object routes from a
  single user/token/IP — they are sweeping for ids that return data. Alert and rate-limit.
- **Cross-owner access ratio:** instrument handlers to record, for each request, whether
  `object.owner == caller`. A session suddenly touching many objects it does not own is the event you
  most want — this catches the *successful* IDOR that status codes alone miss (every response is a
  legitimate-looking `200`).
- **Anomalous breadth:** a normal user typically touches a handful of their own objects; one touching
  hundreds across many owners, or hitting admin routes it never used before, is an outlier worth a
  signal.
- **Decode-and-tamper on "opaque" refs:** repeated requests to a document/ref endpoint with
  systematically varying tokens indicate someone reversed your encoding scheme.
- **Rate-limit and throttle** object endpoints, and lock/alert on enumeration thresholds — this is
  containment, not a fix, but it buys time and generates the telemetry above.

## Key takeaways

- **IDOR = a missing object-level authorization check.** It is the canonical **OWASP A01 Broken
  Access Control** flaw. The server verifies *who you are* and forgets to verify *whether this object
  is yours*.
- **The reference type is a red herring.** Sequential, UUID, filename, or base64 — unpredictability
  slows *discovery*, never substitutes for *authorization*. Decode encoded ids; harvest leaked UUIDs.
- **Prove it with two accounts you own.** Replay A's request with B's id (and vice-versa); a `200`
  across the boundary is an unambiguous finding you can demonstrate safely before touching real data.
- **Test every channel and every verb.** Ids live in paths, queries, bodies, JSON, cookies, and
  headers; write-side IDOR (`POST`/`PUT`/`DELETE`) is an integrity breach as serious as the read-side
  confidentiality breach.
- **Classify the finding:** horizontal vs vertical; object-level vs function-level vs mass assignment.
  Each is fixed in a different place, and the label drives the fix.
- **Fix it by enforcing ownership server-side on every request, deny-by-default, and binding mutable
  fields explicitly** — then detect the enumeration (id bursts, authz-failure spikes, cross-owner
  access ratio) as defence in depth.

## Further reading

- OWASP — *A01:2021 Broken Access Control* — https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- OWASP Cheat Sheet Series — *Insecure Direct Object Reference Prevention* —
  https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
- OWASP Cheat Sheet Series — *Authorization* and *Mass Assignment* —
  https://cheatsheetseries.owasp.org/
- OWASP WSTG — *Testing for Insecure Direct Object References* (WSTG-ATHZ-04) and the Authorization
  testing family — https://owasp.org/www-project-web-security-testing-guide/
- OWASP API Security Top 10 — *API1:2023 Broken Object Level Authorization (BOLA)* and
  *API3:2023 Broken Object Property Level Authorization* —
  https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- PortSwigger Web Security Academy — *Insecure direct object references* and *Access control
  vulnerabilities* — https://portswigger.net/web-security/access-control/idor
- MITRE — CWE-639 (Authorization Bypass Through User-Controlled Key), CWE-284 (Improper Access
  Control), CWE-285 (Improper Authorization), CWE-566, CWE-915 (mass assignment); CAPEC-180.
- Burp Suite docs — *Autorize* extension; *AuthMatrix* — automating multi-account access-control
  checks.

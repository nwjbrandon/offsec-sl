# Lab: SQL Injection — discover, classify, and exploit on local targets

Course: WEB-200 (Web Attacks with Kali Linux) · Module 06 · Level 200 (OSWA)

## Goal

Work the full SQLi methodology — discover, classify, and exploit — by hand against intentionally
vulnerable apps you host locally, then confirm with **sqlmap**. You practise against the **same
application code backed by two different engines (MySQL and PostgreSQL)** so the dialect differences
from Module 05 become muscle memory, plus **DVWA** for its graded SQLi and blind-SQLi levels. You
finish holding these planted markers, each a measurable success condition:

```
FLAG 1  union-based     WEB200{union_based_1a2b}     value of flags.value, pulled via UNION
FLAG 2  auth bypass     WEB200{auth_bypass_e5f6}     admin dashboard reached with NO valid password
FLAG 3  boolean blind   WEB200{blind_bool_c3d4}      users.secret of 'admin', char-by-char, blind
FLAG 4  file read (MY)  WEB200{file_read_mysql_7a8b} read from disk via MySQL LOAD_FILE
FLAG 5  file read (PG)  WEB200{file_read_pgsql_9c0d} read from disk via PostgreSQL pg_read_file
TASK    time-based      a measured ~3s delay that proves a true condition with no visible output
TASK    sqlmap confirm  sqlmap independently dumps the users table and recovers FLAG 3
```

Everything is `localhost` only. **Never** point any payload, fuzzer, or sqlmap run at a host you do
not own. These containers are deliberately insecure — do not expose them beyond `127.0.0.1`.

## Requirements

- **Docker** with the Compose plugin (`docker compose version` >= v2). The lab builds/pulls:
  - `php:8.3.14-apache` (built into `web200-m06-sqli-app:1.0` with both PDO drivers)
  - `mysql:8.0.40`, `postgres:16.4` (pinned backends, seeded on first start)
  - `vulnerables/web-dvwa:latest` (DVWA — graded SQLi + blind SQLi pages)
- **sqlmap** for the automation exercise. On Kali: `sudo apt install sqlmap`; or
  `pipx install sqlmap`; or clone `github.com/sqlmapproject/sqlmap`. Not required until Exercise 7.
- **curl** (for timing blind attacks) and, recommended, **Burp Suite** or **ZAP** for tampering
  requests and saving them for sqlmap (`-r`).
- `mysql` / `psql` clients are optional — the built image already ships them for ground-truth checks.
- ~2.5 GB disk for images. No internet needed once images are pulled/built.
- Files shipped beside this README:
  - `docker-compose.yml` — the five containers, all bound to `127.0.0.1`.
  - `Dockerfile` — builds the PHP app image with `pdo_mysql` + `pdo_pgsql`.
  - `app/` — the deliberately vulnerable source (`index.php` search, `product.php` blind, `login.php`).
  - `db/init-mysql.sql`, `db/init-pgsql.sql` — the seeded schema, users, flags.
  - `db/mysql-files/planted_secret.txt`, `db/pg-files/planted_secret.txt` — file-read targets.

> **Honest gap:** DVWA publishes only a rolling `:latest` tag, so it is not byte-for-byte pinnable.
> For exact reproducibility, record its digest after first pull
> (`docker image inspect vulnerables/web-dvwa --format '{{index .RepoDigests 0}}'`) and pin to it.
> The shop app and both database engines **are** pinned.

## Setup

```bash
cd lab/
docker compose up -d --build        # first run builds the PHP image and seeds both DBs

# Wait until both databases report healthy (seeding takes ~20-40s on first boot):
docker compose ps
```

Targets once everything is healthy:

| URL | What it is | Notes |
|-----|-----------|-------|
| `http://localhost:8081/` | Shop app → **MySQL** | search (`?search=`), `product.php?id=`, `login.php` |
| `http://localhost:8082/` | Shop app → **PostgreSQL** | identical app, different dialect |
| `http://localhost:8080/` | **DVWA** | log in `admin`/`password`, click *Create / Reset Database* |

**Network diagram:**

```
        you (browser / curl / sqlmap on 127.0.0.1)
                 |            |             |
        :8081    |    :8082   |     :8080   |
      +----------v--+  +------v------+  +---v--------+
      | shop-mysql  |  | shop-pgsql  |  |   DVWA     |
      |  (PHP app)  |  |  (PHP app)  |  | (PHP app + |
      +------+------+  +------+------+  |  own MySQL)|
             |                |         +------------+
      +------v------+  +------v------+
      |  db-mysql   |  |  db-pgsql   |
      |  shopdb     |  |  shopdb     |
      +-------------+  +-------------+
   all containers on an internal Docker network; only these ports exposed on 127.0.0.1
```

> **Tip:** send payloads with `curl -G '<url>' --data-urlencode "<param>=<payload>"` so special
> characters (`'`, spaces, `#`) survive, or tamper the request in Burp Repeater. Remember MySQL's
> comment is `-- ` (trailing space; write `-- -`); PostgreSQL accepts bare `--`.

---

## Exercise 1 — Discover and classify the search injection (warm-up)

**Scenario.** The product search at `http://localhost:8081/?search=` reflects results and may leak
errors. Treat it as an unknown parameter and run the discovery methodology from the content.

**Do.**
1. Submit a single quote in `search`. Record the error verbatim.
2. From the error, state (a) that injection exists, (b) the backend engine, and (c) the query context
   (quoted string, numeric, or identifier).
3. Prove execution with a **true/false pair** that keeps the query valid (close the `LIKE` with `%'`
   and comment the tail). The two inputs must differ only in a truth value.
4. Repeat steps 1–3 against the PostgreSQL instance at `http://localhost:8082/?search=` and note how
   the error differs.

**Success condition.** Written notes containing: the MySQL and PostgreSQL error strings, the engine
you identified from each, and one true/false pair whose two responses visibly differ (results present
vs. absent) while both remain error-free.

## Exercise 2 — UNION-based extraction: recover FLAG 1 (MySQL)

**Scenario.** You confirmed an in-band injection with reflected rows. Extract a value from a table the
UI never shows.

**Do.**
1. Determine the **column count** with `ORDER BY n` until it errors; confirm with
   `UNION SELECT NULL,NULL,…`.
2. Identify which column positions render **strings** back to you (use a search term that matches no
   real product so only your injected row shows).
3. Fingerprint through the UNION: retrieve the version, the current DB user, and the current database.
4. Using the catalog views (Module 05), enumerate the tables and columns in the current schema, find
   the table that is **not** referenced anywhere in the UI, and extract its stored value.

**Success condition.** You display **`WEB200{union_based_1a2b}`** in the search results table, and your
notes list the column count and the name of the table you pulled it from.

## Exercise 3 — Authentication bypass: recover FLAG 2 (MySQL)

**Scenario.** `http://localhost:8081/login.php` checks credentials in SQL. You have no valid password.

**Do.**
1. Decide which field is injectable (one is hashed before it reaches the query; one is not).
2. Craft an input that makes the query authenticate you as `admin` without knowing the password.
3. Reach the admin dashboard.

**Success condition.** The admin dashboard shows **`WEB200{auth_bypass_e5f6}`**, reached with a
password you never knew. Note the exact username payload you used and *why* it works.

## Exercise 4 — Boolean-blind extraction: recover FLAG 3 (MySQL)

**Scenario.** `http://localhost:8081/product.php?id=` returns only *"Product available"* or *"No such
product"* and never leaks an error. That one bit is your oracle.

**Do.**
1. Confirm the oracle: make the page say *available* for a true condition and *not found* for a false
   one, keeping the query valid.
2. Find the **length** of the `admin` user's `secret`.
3. Extract the `secret` **one character at a time** by comparing each character's `ASCII` code
   (binary-search the printable range). Reassemble the string.

**Success condition.** You recover **`WEB200{blind_bool_c3d4}`** purely from the available/not-found
responses — no error message, no reflected row. Keep the request log that shows the per-character
probing. (You may script it; writing the loop is part of the skill.)

## Exercise 5 — Time-based blind confirmation (MySQL + PostgreSQL)

**Scenario.** Some injections give no visible difference at all. Prove execution with the clock.

**Do.**
1. On the MySQL `product.php?id=` sink, make the response take ~3s when a condition is **true** and
   return immediately when it is **false**. Measure with
   `curl -s -o /dev/null -w '%{time_total}\n'`.
2. Do the same on the PostgreSQL instance (`http://localhost:8082/product.php?id=`) using that
   engine's delay function — note how the payload differs from MySQL's.
3. (Stretch) Turn the delay into a data oracle: gate the 3s delay on one character of the admin
   `secret` and confirm it matches what you found in Exercise 4.

**Success condition.** A measured ~3s delay for a true condition and sub-second for a false one, on
**both** engines, captured in your notes with the two different payloads side by side.

## Exercise 6 — Dialect tour + DVWA (PostgreSQL UNION & graded blind)

**Scenario.** The same bug feels different per engine, and DVWA lets you ratchet difficulty.

**Do.**
1. Re-solve Exercise 2 against **PostgreSQL** (`:8082`). You will hit at least one difference: the
   price column rejects strings in a UNION (`invalid input syntax for type numeric`), and the catalog
   query scopes to `table_schema='public'`. Recover FLAG 1 from PostgreSQL and note each dialect delta
   you had to make.
2. In **DVWA** (`:8080`), log in, reset the database, and solve the **SQL Injection** page at
   **Low**, then raise **DVWA Security** to **Medium** and **High** and solve it again — High submits
   the injection via a session value, forcing you to tamper the request rather than the URL.
3. Solve the **SQL Injection (Blind)** page at **Low** and **Medium**, identifying whether you are
   using the boolean or time oracle.

**Success condition.** FLAG 1 extracted from the PostgreSQL backend with a written list of the
MySQL→PostgreSQL payload changes; plus DVWA SQLi solved at Low/Medium/High and Blind solved at
Low/Medium, with the injection point and technique named for each.

## Exercise 7 — Automate and confirm with sqlmap; read files where permitted

**Scenario.** You can now do it by hand. Use sqlmap to confirm independently and to try file access.

**Do.**
1. Run sqlmap against the MySQL search parameter. Let it fingerprint, enumerate databases/tables, and
   **dump the `users` table**. Confirm it recovers the admin `secret` you extracted in Exercise 4.
2. Run sqlmap against the **blind** `product.php?id=` parameter restricted to blind techniques, and
   confirm it reaches the same data without any in-band channel.
3. **File read, where the account permits it:**
   - MySQL: using UNION, read the planted file at `/var/lib/mysql-files/planted_secret.txt`
     (the lab grants the app account `FILE`). Recover FLAG 4.
   - PostgreSQL: using UNION, read the planted file at `/planted_secret.txt` (the lab's PG app account
     is a superuser — the image default). Recover FLAG 5.
   - In your notes, state exactly which privilege each read required and what removing it would do.

**Success condition.** sqlmap's `users` dump contains **`WEB200{blind_bool_c3d4}`**; and you display
**`WEB200{file_read_mysql_7a8b}`** (MySQL) and **`WEB200{file_read_pgsql_9c0d}`** (PostgreSQL) through
the injection.

## Exercise 8 — Capstone: full manual chain, no sqlmap

**Scenario.** Prove you own the methodology end to end, by hand only.

**Do.** Starting from zero knowledge of a backend (pick MySQL *or* PostgreSQL), and using **only
manual techniques** (no sqlmap):
1. Discover and classify the injection in `search`.
2. Enumerate schema → tables → columns through the catalog.
3. Extract FLAG 1 via UNION.
4. Bypass the login for FLAG 2.
5. Extract FLAG 3 via the blind oracle (boolean or time).
6. Read a server file for FLAG 4 or FLAG 5.
Write it up as a short findings note: the injection point, its classification, the payload for each
step, and the one code-level fix that would have stopped all of it.

**Success condition.** All four reachable flags for your chosen engine collected by hand, plus a
written classification and the single remediation (parameterized queries) named correctly.

## Teardown / reset

```bash
# Stop and remove containers AND the seeded database volumes (full clean reset):
docker compose down -v

# Remove the built app image and pulled images (optional):
docker rmi web200-m06-sqli-app:1.0 mysql:8.0.40 postgres:16.4 php:8.3.14-apache vulnerables/web-dvwa:latest
```

If `INTO OUTFILE` left a `proof_*.txt` inside the MySQL container during Exercise 7, `down -v` discards
it with the container. Clear any Burp/ZAP history and browser sessions you opened against the lab.

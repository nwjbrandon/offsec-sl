# Lab: SQL Injection Attacks — from one unquoted parameter to code execution

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 07 · Level 200 (OSCP)

## Goal

Exploit every major class of SQL injection against a web application **you run and own**, using the
exact method the module teaches: confirm the injection and its context, pick the technique the page's
oracle allows, enumerate the database, then escalate past the data to files and a shell. You will
collect **six values** that each prove one skill:

| # | Skill | Deliverable |
|---|-------|-------------|
| A | Authentication bypass (MySQL) | `FLAG-AUTHBYPASS-...` from the admin dashboard |
| B | UNION-based extraction (MySQL) | `FLAG-UNION-...` from the `secrets` table |
| C | Blind SQLi (MySQL) | the admin **password hash** (32 hex chars), exfiltrated char-by-char |
| D | File read via `LOAD_FILE` (MySQL) | `FLAG-FILEREAD-...` from a file on the DB server |
| E | RCE via `INTO OUTFILE` (MySQL) | `FLAG-RCE-...` from `/flag.txt` on the web container |
| F | UNION-based extraction (PostgreSQL) | `FLAG-PGSQL-...` from the `report_secrets` table |

Everything is **local, legal and self-contained**. Four containers sit on one private Docker network:
a pinned **Kali attacker**, a custom **PHP/Apache app** (`pen200-m07-web`, "Acme Store", source in
`web/`), a **MySQL 8** backend (`pen200-m07-db`, schema in `mysql/`) and a **PostgreSQL 16** backend
(`pen200-m07-pgdb`, schema in `postgres/`). Only the web app is published, to **loopback**
(`127.0.0.1:8080`); the databases are reachable only through the app or from Kali. Point your tools at
this app and **nothing else, ever**.

## Requirements

- **Docker** with the Compose v2 plugin:
  ```bash
  docker --version
  docker compose version
  ```
- About **3 GB of disk** (Kali + a PHP build + MySQL + PostgreSQL) and ~2 GB RAM free.
- A text editor on your host for your deliverable, `sqli-notes.md`. Record every flag with the exact
  request that produced it.
- Optional: Burp Suite Community or OWASP ZAP on your host to capture the login POST and save it as a
  request file for `sqlmap`.

## Setup

From this `lab/` directory:

```bash
./setup.sh
```

By hand:

```bash
docker compose up -d --build
docker compose ps        # all four: pen200-m07-kali/-web/-db/-pgdb should be "Up"
```

Give the databases **~20–30 seconds** to seed. Then confirm the app and both backends answer:

```bash
curl -s -o /dev/null -w 'web %{http_code}\n' http://127.0.0.1:8080/              # expect 200
curl -s 'http://127.0.0.1:8080/product.php?id=1' | grep -o 'Widget A'            # MySQL alive
curl -s 'http://127.0.0.1:8080/report.php?region=EMEA' | grep -o 'K. Novak'      # PostgreSQL alive
```

Install the tooling inside Kali (the base image is minimal):

```bash
docker exec -it pen200-m07-kali bash
# inside Kali:
apt-get update && apt-get install -y sqlmap curl hashcat python3
# from Kali, the target is  http://pen200-m07-web/  (or http://127.0.0.1:8080 from your host)
```

> **Reproducibility / pinning.** The `web` image builds from `php:8.2.26-apache-bookworm`; the
> databases are pinned to `mysql:8.0.40` and `postgres:16.4`. The Kali tag is `latest` — a *rolling*
> release that moves over time. For an exactly reproducible run, pin the digests:
> ```bash
> docker image inspect --format '{{index .RepoDigests 0}}' mysql:8.0.40
> docker image inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
> # put the ...@sha256:<hash> into docker-compose.yml's "image:" fields
> ```

> **Why the lab is exploitable (and what that teaches).** The app concatenates input into queries; the
> MySQL `webuser` holds the `FILE` privilege; MySQL runs with `secure_file_priv` emptied; and the
> `uploads/` directory is a volume shared by the web and database containers so an `INTO OUTFILE`
> webshell is served by Apache. Each of these is a real-world misconfiguration — the `content.md`
> mitigation section tells you how to remove every one.

## Network diagram

```
  Your host machine
  +---------------------------------------------------------------------------+
  |  Browser / curl / Burp  --> http://127.0.0.1:8080  (loopback only)        |
  |  Docker Engine                                                            |
  |                                                                           |
  |   private bridge network: pen200-m07-sqli                                 |
  |                                                                           |
  |   +---------------------+      +-----------------------------+            |
  |   | pen200-m07-kali     |      | pen200-m07-web  (Acme Store) |  store.acme.lab
  |   | ATTACKER            |----->|  80/tcp PHP/Apache           |            |
  |   | sqlmap/curl/hashcat |      |   /flag.txt  (FLAG-RCE)      |            |
  |   +---------------------+      |   /uploads  (shared volume)  |            |
  |                                +--------+-----------+---------+            |
  |                                         |           |                      |
  |                                  mysqli |           | pdo_pgsql            |
  |                                         v           v                      |
  |                      +------------------+--+   +----+-------------------+   |
  |                      | pen200-m07-db       |   | pen200-m07-pgdb        |   |
  |                      | MySQL 8  FILE priv  |   | PostgreSQL 16          |   |
  |                      | /opt/db_flag.txt    |   | report_secrets table   |   |
  |                      | shares /uploads <---+---+ (FLAG-PGSQL)           |   |
  |                      +---------------------+   +------------------------+   |
  |                                                                           |
  |   In scope: pen200-m07-web ONLY (via 127.0.0.1:8080 from the host, or by  |
  |   container name from Kali). Your LAN, the internet and any public IP are |
  |   OUT of scope.                                                           |
  +---------------------------------------------------------------------------+
```

## Exercises

Do them in order; each builds a skill the next relies on. Record every answer — with the exact request
that produced it — in `sqli-notes.md` on your host. "Success condition" is how you know you are done.
Do not read `answers/` until you have attempted all seven.

### Exercise 1 — Find and confirm the injection points

Probe the three MySQL-backed inputs (`product.php?id=`, `search.php?q=`, the `login.php` form) and the
PostgreSQL-backed `report.php?region=`. For each, determine **whether** it is injectable and in **what
context** (numeric, single-quoted string, or inside a `LIKE`). Use a boolean differential
(always-true vs always-false) to confirm, and note which pages reveal database errors.

- **Success condition:** `sqli-notes.md` states, for each of the four inputs, (a) injectable yes/no,
  (b) the context, and (c) whether the page returns query data, a database error, or only a
  found/not-found message. Include the two requests (true and false) that confirmed one of them.

### Exercise 2 — Authentication bypass (Flag A)

Log in to `login.php` as the administrator **without knowing the password** by rewriting the login
query's `WHERE` clause. A successful admin login prints the dashboard token.

- **Success condition:** `sqli-notes.md` records the username/password payload you submitted and the
  recovered **`FLAG-AUTHBYPASS-...`**. Note in one line why input filtering would not reliably stop
  this and what the correct fix is.

### Exercise 3 — Determine the column count and extract with UNION (Flag B)

On `product.php`, find the number of columns the query returns and which column positions are rendered
on the page. Then use `UNION SELECT` to read the `version()`, the current database, and finally the
value stored in the hidden **`secrets`** table.

- **Success condition:** `sqli-notes.md` records (a) the column count and how you found it, (b) which
  positions display, (c) the MySQL version and current database, and (d) the **`FLAG-UNION-...`** value
  from `secrets`.

### Exercise 4 — Enumerate the schema from `information_schema`

Still on `product.php`, use `information_schema` to list the tables in the current database and the
columns of the `users` table, then dump the `users` table (usernames, roles, password hashes).

- **Success condition:** `sqli-notes.md` lists the application's tables, the column names of `users`,
  and the three users with their roles and password hashes. State which user is the `admin`.

### Exercise 5 — Blind SQLi: exfiltrate the admin password hash (Flag C)

`search.php` returns no data and no errors — only "Products found." / "No products found." Treat that
as a boolean oracle and, using `SUBSTRING` + `ASCII` comparisons, recover the **admin user's 32-char
MD5 password hash** one character at a time. Doing 32 characters by hand is impractical — write (or
adapt) a short script. Then confirm the same injection point also supports a **time-based** test with
`SLEEP()`.

- **Success condition:** `sqli-notes.md` contains the full **32-hex-character admin password hash**
  recovered through the blind oracle, the script or request pattern you used, and one true/false
  `SLEEP()` pair demonstrating the time-based oracle. (Bonus: crack the hash with `hashcat -m 0` and
  record the plaintext.)

### Exercise 6 — Read a file from the database server (Flag D)

Confirm the MySQL user's privileges and the `secure_file_priv` setting, then use `LOAD_FILE` to read
the file `/opt/db_flag.txt` from the **database server's** filesystem through the `product.php` UNION.

- **Success condition:** `sqli-notes.md` records the evidence that the DB user holds the `FILE`
  privilege, the `secure_file_priv` value, and the **`FLAG-FILEREAD-...`** contents of
  `/opt/db_flag.txt`. Note one other file this capability would let you read on a real target.

### Exercise 7 — Cross the DBMS boundary: PostgreSQL UNION (Flag F)

Switch to `report.php`, which is backed by **PostgreSQL**, not MySQL. Confirm the DBMS (its error text
and `version()` differ from MySQL), find the column count, and UNION-extract the value from the
`report_secrets` table. Note at least two concrete syntax differences you had to use versus the MySQL
pages.

- **Success condition:** `sqli-notes.md` records the PostgreSQL `version()` string, the
  **`FLAG-PGSQL-...`** value, and at least two dialect differences you applied (e.g. `||` vs
  `CONCAT`, `pg_sleep` vs `SLEEP`, no `@@version`, comment style).

### Exercise 8 — RCE via SQLi, then automate the whole target with sqlmap (capstone)

Two parts, both against `pen200-m07-web` only.

1. **Manual RCE.** Using the `FILE` privilege you confirmed in Exercise 6, write a PHP webshell into the
   web-served `uploads/` directory with `INTO OUTFILE`, then call it over HTTP to run commands. Read
   `/flag.txt` on the web container.
2. **Automation.** Reproduce your findings with `sqlmap`: fingerprint `product.php?id=`, dump the
   `acmestore.users` table, and (for the login form) save the POST request and run sqlmap against the
   `username` parameter. Compare sqlmap's reported injection technique and payload with the vector you
   found by hand.

- **Success condition:** `sqli-notes.md` contains (a) the `INTO OUTFILE` request you used, the URL of
  your webshell, and the **`FLAG-RCE-...`** read from `/flag.txt`; and (b) sqlmap output showing the
  dumped `users` table and the technique/payload it used, with a 2–3 line comparison to your manual
  vector. Finish the file as a complete record: all six flags/values, each attributed to the technique
  and request that produced it, plus a 3–5 line summary of the top fixes a defender should apply first
  (parameterised queries, drop the `FILE` privilege, lock down `secure_file_priv`, stop returning DB
  errors to clients).

## Teardown

```bash
./teardown.sh            # or:  docker compose down -v
```

The `-v` removes the shared `dropzone` volume, so the webshell you wrote in Exercise 8 does not persist
to the next run. To also delete the lab images and reclaim disk:

```bash
./teardown.sh --purge
```

Your `sqli-notes.md` lives on your host, so teardown does not touch it — keep it as proof you completed
the module.

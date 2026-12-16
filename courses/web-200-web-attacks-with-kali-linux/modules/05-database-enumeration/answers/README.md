# Answers: Database Enumeration

Course: WEB-200 (Web Attacks with Kali Linux) · Module 05 · Level 200 (OSWA)

Full worked solutions for the lab in `../lab/`. Output below is representative — exact version build
numbers and timestamps vary. Commands assume the clients are on the host; where `sqlcmd` is not
installed, prefix the MSSQL commands with
`docker exec -it m05-mssql /opt/mssql-tools18/bin/sqlcmd` and drop the `-S 127.0.0.1,1433` (use
`-S localhost`).

Throughout: admin passwords are `Str0ng!Passw0rd`, the `webapp` password is `WebApp!123`.

---

## Exercise 1 — Fingerprint every engine

The whole point is that each engine needs a *different* spelling.

```bash
# MySQL
mysql -h 127.0.0.1 -P 3306 -u webapp -pWebApp!123 -e \
  "SELECT VERSION() AS version, CURRENT_USER() AS whoami, DATABASE() AS db;" webappdb
# +-----------+-----------------+---------+
# | version   | whoami          | db      |
# | 8.0.40    | webapp@%        | webappdb|
# +-----------+-----------------+---------+

# PostgreSQL
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -p 5432 -U webapp -d webappdb -c \
  "SELECT version(), current_user, current_database();"
# version -> PostgreSQL 16.4 (Debian ...)  current_user -> webapp  current_database -> webappdb

# MSSQL
sqlcmd -S 127.0.0.1,1433 -U webapp -P 'WebApp!123' -No -d webappdb -Q \
  "SELECT @@VERSION; SELECT SYSTEM_USER AS whoami, DB_NAME() AS db;"
# Microsoft SQL Server 2022 (RTM-CU14) ...   whoami -> webapp   db -> webappdb

# SQLite
sqlite3 sqlite/webapp.db "SELECT sqlite_version();"
# 3.x  (no user / no database concept)
```

**Reasoning / dead ends.** Run the *wrong* function on purpose to see the fingerprint behaviour:

- `SELECT @@VERSION;` on PostgreSQL → `ERROR: syntax error at or near "@"`.
- `SELECT version();` on MSSQL → `'version' is not a recognized built-in function name`.
- `SELECT sqlite_version();` on MySQL → `FUNCTION webappdb.sqlite_version does not exist`.

That error *is* the information: the function that succeeds identifies the engine, which is exactly how
you fingerprint a backend blind through an injection point in Module 06.

**Deliverable:** MySQL `8.0.40` / `webapp@%` / `webappdb`; PostgreSQL `16.4` / `webapp` / `webappdb`;
MSSQL `Microsoft SQL Server 2022` / `webapp` / `webappdb`; SQLite `3.x`, no user/db.

---

## Exercise 2 — Enumerate schemas and tables

```bash
# MySQL - standard catalog, then the shortcut
mysql -h 127.0.0.1 -u webapp -pWebApp!123 -e \
  "SELECT schema_name FROM information_schema.SCHEMATA;"
mysql -h 127.0.0.1 -u webapp -pWebApp!123 -e \
  "SELECT table_name FROM information_schema.TABLES WHERE table_schema='webappdb';"
# -> app_secrets, customers, orders, products      (shortcut: SHOW TABLES IN webappdb;)

# PostgreSQL - databases vs schemas vs tables
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -U webapp -d webappdb -c \
  "SELECT datname FROM pg_database WHERE datistemplate=false;"       -- databases
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -U webapp -d webappdb -c \
  "SELECT table_name FROM information_schema.tables
   WHERE table_schema='public' AND table_type='BASE TABLE';"          -- tables  (shortcut: \dt)
# -> app_secrets, customers, orders, products

# MSSQL - native sys.objects (type U = user table)
sqlcmd -S 127.0.0.1,1433 -U webapp -P 'WebApp!123' -No -d webappdb -Q \
  "SELECT name FROM sys.objects WHERE type='U';"
# -> customers, products, orders, app_secrets

# SQLite - sqlite_master
sqlite3 sqlite/webapp.db "SELECT name FROM sqlite_master WHERE type='table';"
# -> customers, products, orders, app_secrets      (shortcut: .tables)
```

**Reasoning.** On PostgreSQL the common confusion is database vs schema: your psql connection is bound
to the `webappdb` *database*; the app tables live in the `public` *schema* inside it. `information_schema`
only shows the current database, so to see another database's tables you must reconnect with `-d other`.

**Deliverable:** all four engines return `customers`, `products`, `orders`, `app_secrets` in `webappdb`.

---

## Exercise 3 — Enumerate the `customers` columns

```bash
# MySQL
mysql -h 127.0.0.1 -u webapp -pWebApp!123 -e \
  "SELECT column_name, data_type, is_nullable FROM information_schema.COLUMNS
   WHERE table_schema='webappdb' AND table_name='customers' ORDER BY ordinal_position;"

# PostgreSQL
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -U webapp -d webappdb -c \
  "SELECT column_name, data_type, is_nullable FROM information_schema.columns
   WHERE table_name='customers' ORDER BY ordinal_position;"
# psql shortcut:  \d customers

# MSSQL
sqlcmd -S 127.0.0.1,1433 -U webapp -P 'WebApp!123' -No -d webappdb -Q \
  "SELECT c.name, t.name AS type FROM sys.columns c
   JOIN sys.types t ON c.user_type_id=t.user_type_id
   WHERE c.object_id=OBJECT_ID('dbo.customers');"

# SQLite
sqlite3 sqlite/webapp.db "PRAGMA table_info(customers);"
```

Columns (identical schema across engines): `id`, `username`, `email`, `password_hash`, `created_at`.
Types differ by dialect: `VARCHAR`/`varchar` (MySQL/MSSQL), `character varying` (PostgreSQL reports it
that way), `TEXT`/`INTEGER` (SQLite type affinity).

**Deliverable:** at least `username`, `email`, `password_hash` enumerated on every engine, with the
catalog/command named: `information_schema.COLUMNS`, `sys.columns`, `PRAGMA table_info`.

---

## Exercise 4 — Retrieve a specific seeded value

Now that the columns are known, reading is trivial:

```bash
mysql -h 127.0.0.1 -u webapp -pWebApp!123 -e \
  "SELECT username,email,password_hash FROM customers WHERE username='mdiaz';" webappdb
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -U webapp -d webappdb -c \
  "SELECT username,email,password_hash FROM customers WHERE username='mdiaz';"
sqlcmd -S 127.0.0.1,1433 -U webapp -P 'WebApp!123' -No -d webappdb -Q \
  "SELECT TOP 1 username,email,password_hash FROM customers WHERE username='mdiaz';"
sqlite3 sqlite/webapp.db "SELECT username,email,password_hash FROM customers WHERE username='mdiaz';"
```

**Deliverable:** `mdiaz` → `mdiaz@shop.lab` and the engine-specific `password_hash` (each seed file
plants a different example hash, so the hash string differs per engine; the email is constant).

---

## Exercise 5 — Extract the planted flag row

```bash
mysql  -h 127.0.0.1 -u webapp -pWebApp!123 -e \
  "SELECT secret_value FROM app_secrets WHERE label='module-05-flag';" webappdb
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -U webapp -d webappdb -c \
  "SELECT secret_value FROM app_secrets WHERE label='module-05-flag';"
sqlcmd -S 127.0.0.1,1433 -U webapp -P 'WebApp!123' -No -d webappdb -Q \
  "SELECT secret_value FROM dbo.app_secrets WHERE label='module-05-flag';"
sqlite3 sqlite/webapp.db \
  "SELECT secret_value FROM app_secrets WHERE label='module-05-flag';"
```

**Deliverable (flags):**

| Engine | Flag |
|--------|------|
| MySQL | `FLAG{mysql_information_schema_unlocked}` |
| PostgreSQL | `FLAG{postgres_pg_catalog_unlocked}` |
| MSSQL | `FLAG{mssql_sys_objects_unlocked}` |
| SQLite | `FLAG{sqlite_master_unlocked}` |

The flags differ by engine on purpose — if you got the same string four times you queried one backend
four times.

---

## Exercise 6 — Enumerate users and privileges

```bash
# MySQL - list accounts (needs the admin), then check what webapp itself has.
mysql -h 127.0.0.1 -u root -pStr0ng!Passw0rd -e "SELECT user,host FROM mysql.user;"
mysql -h 127.0.0.1 -u webapp -pWebApp!123 -e "SHOW GRANTS FOR CURRENT_USER();"
# -> GRANT SELECT, INSERT, UPDATE ON `webappdb`.* TO `webapp`@`%`   (no admin, one DB only)
# As webapp, SELECT FROM mysql.user is DENIED -> proves it is not privileged.

# PostgreSQL - roles and the superuser flag.
PGPASSWORD='Str0ng!Passw0rd' psql -h 127.0.0.1 -U postgres -d webappdb -c \
  "SELECT rolname, rolsuper FROM pg_roles ORDER BY rolname;"
# -> postgres | t     webapp | f        (webapp is NOT a superuser)
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -U webapp -d webappdb -c \
  "SELECT grantee,table_name,privilege_type FROM information_schema.role_table_grants
   WHERE grantee=current_user;"

# MSSQL - logins, and the sysadmin test.
sqlcmd -S 127.0.0.1,1433 -U sa -P 'Str0ng!Passw0rd' -No -Q \
  "SELECT name,type_desc FROM sys.server_principals WHERE type IN ('S','U');"
sqlcmd -S 127.0.0.1,1433 -U webapp -P 'WebApp!123' -No -d webappdb -Q \
  "SELECT IS_SRVROLEMEMBER('sysadmin') AS am_i_sa;"
# -> am_i_sa = 0   (webapp is not sysadmin)
```

SQLite: **not applicable** — SQLite has no accounts, roles or privileges. The only access control is
OS-level file permissions on `webapp.db`; anyone who can read the file can read every table.

**Deliverable:** `webapp` is a non-superuser scoped to `webappdb` on all three servers; admins are
`root` (MySQL), the `postgres` superuser role (PostgreSQL), and `sa` (MSSQL). This is the least-privilege
posture Module 06 will test against: an injection through `webapp` cannot reach other databases or run
admin-only operations.

---

## Exercise 7 — Translate one enumeration across all dialects (capstone)

Same logical result — `"<identity> | <flag>"` — four dialects:

```bash
# MySQL: CONCAT(), LIMIT
mysql -h 127.0.0.1 -u webapp -pWebApp!123 -e \
 "SELECT CONCAT(CURRENT_USER(),' | ',
    (SELECT secret_value FROM app_secrets WHERE label='module-05-flag' LIMIT 1));" webappdb
# webapp@% | FLAG{mysql_information_schema_unlocked}

# PostgreSQL: || concatenation, LIMIT
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -U webapp -d webappdb -tc \
 "SELECT current_user || ' | ' ||
    (SELECT secret_value FROM app_secrets WHERE label='module-05-flag' LIMIT 1);"
# webapp | FLAG{postgres_pg_catalog_unlocked}

# MSSQL: + concatenation, TOP
sqlcmd -S 127.0.0.1,1433 -U webapp -P 'WebApp!123' -No -d webappdb -Q \
 "SELECT SYSTEM_USER + ' | ' +
    (SELECT TOP 1 secret_value FROM app_secrets WHERE label='module-05-flag');"
# webapp | FLAG{mssql_sys_objects_unlocked}

# SQLite: || concatenation, LIMIT, literal in place of a 'user'
sqlite3 sqlite/webapp.db \
 "SELECT 'file' || ' | ' ||
    (SELECT secret_value FROM app_secrets WHERE label='module-05-flag' LIMIT 1);"
# file | FLAG{sqlite_master_unlocked}
```

**Tokens that changed between engines:**

| Token | MySQL | PostgreSQL | MSSQL | SQLite |
|-------|-------|------------|-------|--------|
| concatenation | `CONCAT(a,b,c)` | `a \|\| b` | `a + b` | `a \|\| b` |
| current identity | `CURRENT_USER()` | `current_user` | `SYSTEM_USER` | *(none — literal)* |
| row cap | `LIMIT 1` | `LIMIT 1` | `TOP 1` | `LIMIT 1` |

That table is the SQLi payload-translation skill in miniature: when you discover the backend in
Module 06, these are the exact edits you make to turn a payload that works on one engine into one that
works on another.

---

## Self-check quiz

1. You inject `SELECT @@VERSION` and get `syntax error at or near "@"`. Which engine is it most likely
   *not*, and which is it likely to be?
2. Which single catalog is shared by MySQL, PostgreSQL and MSSQL for listing tables and columns, and
   which engine lacks it entirely?
3. On PostgreSQL, what is the difference between a *database* and a *schema*, and why can't you see
   another database's tables from your current `information_schema`?
4. Give the concatenation operator/function for each of MySQL, PostgreSQL, MSSQL and SQLite.
5. How do you cap the number of returned rows to 5 on MySQL/PostgreSQL versus on MSSQL?
6. Which MSSQL catalog object lists user tables, and what `type` value filters to them?
7. Why does enumerating that the app connects as `root`/`sa`/a superuser matter more than the schema
   contents themselves?
8. What is SQLite's equivalent of `information_schema`, and what does SQLite use instead of database
   user accounts for access control?
9. Name two detection signals a defender would use to spot database enumeration from the application
   account.
10. The app account can *see* a table in `information_schema` but gets "permission denied" selecting
    its rows. What does that tell you about the difference between the catalog and grants?

### Answers

1. The error rules out **MSSQL** (where `@@VERSION` is valid) — `@` as a syntax error points to
   **PostgreSQL**; you'd confirm with `SELECT version();`. (MySQL accepts `@@version` too, so the
   `@`-syntax error specifically indicates Postgres.)
2. **`information_schema`** (SCHEMATA/TABLES/COLUMNS) is shared by MySQL, PostgreSQL and MSSQL;
   **SQLite** has no `information_schema` — it uses `sqlite_master` and `PRAGMA`.
3. A PostgreSQL *database* is a top-level container; a *schema* (e.g. `public`) is a namespace of tables
   *inside* one database. A connection is bound to one database, and `information_schema` reflects only
   that current database — to read another database's tables you must reconnect to it (`-d other`).
4. MySQL `CONCAT(a,b)` (not `||` by default); PostgreSQL `a || b`; MSSQL `a + b`; SQLite `a || b`.
5. MySQL/PostgreSQL/SQLite: `... LIMIT 5`. MSSQL: `SELECT TOP 5 ...` (or
   `... ORDER BY x OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY`).
6. **`sys.objects`**, filtered with **`type = 'U'`** (user table); columns come from `sys.columns`.
7. Because the account's privileges bound everything an injection can do: a least-privileged account
   confines the attacker to the app's own data and blocks stacked/admin operations, while a
   superuser/`sa` connection turns any injection into full-server compromise (file read/write,
   OS command execution, all databases). The schema is only reachable within what the account allows.
8. SQLite's catalog is **`sqlite_master`** (plus `PRAGMA table_info`, `PRAGMA database_list`). SQLite
   has no accounts or roles; access control is purely **OS file permissions** on the `.db` file.
9. Any two of: reads of `information_schema`/`pg_catalog`/`sys.*` by the app account (which the ORM
   never issues); `UNION`-shaped or repeated near-identical queries differing by one literal; spikes in
   SQL error rates (error-based enumeration); references to catalog objects or other databases the app
   never touches; connections from an unexpected source to the DB port.
10. The **catalog describes structure and is visible broadly**, but **grants control data access
    separately** — being able to enumerate a table's existence/columns does not imply `SELECT` rights on
    its rows. Enumeration maps the schema; privileges decide what you can actually read.

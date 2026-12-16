# Lab: Database Enumeration

Course: WEB-200 (Web Attacks with Kali Linux) · Module 05 · Level 200 (OSWA)

## Goal

Enumerate the structure of four relational engines — **MySQL, PostgreSQL, Microsoft SQL Server and
SQLite** — using legitimate client connections and each engine's **system catalog**. For every engine
you will recover its version string, enumerate the `webappdb` schema (tables and the `customers`
columns), read a specific seeded value, extract a planted flag row, and record the current
user/privilege level. The point is to build the enumeration mental model you will later apply blind,
through an injection parameter, in Module 06. No exploitation happens here — you query databases you
own, directly.

Everything runs on `localhost`. The engines are seeded with an **identical schema** so you can feel
the dialect differences while the data stays constant.

## Requirements

- Docker + Docker Compose v2 (`docker compose version`).
- Database CLI clients on the host (Kali):
  `sudo apt install default-mysql-client postgresql-client sqlite3`
  and Microsoft's `mssql-tools18` for `sqlcmd` (or run `sqlcmd` from inside the `m05-mssql` container —
  see Exercise 3).
- ~3 GB disk and ~3 GB RAM free (the MSSQL image is the heavy one).
- **Apple Silicon / ARM note:** the SQL Server image is x86_64 only and runs under emulation
  (Docker Desktop + Rosetta). It works but starts slowly — give it a minute and watch
  `docker compose ps` until `m05-mssql` is `healthy`. If you cannot run it at all, the MySQL,
  PostgreSQL and SQLite exercises still stand on their own; SQLite is the guaranteed-local fallback.

## Setup

```bash
cd lab/

# 1. Start the three server engines. The one-shot m05-mssql-init container seeds MSSQL
#    and then exits (that is expected).
docker compose up -d

# 2. Wait until mysql, postgres and mssql all report "healthy":
docker compose ps

# 3. Build the SQLite single-file database locally (no container needed):
sqlite3 sqlite/webapp.db < sqlite/schema.sql
sqlite3 sqlite/webapp.db '.tables'      # sanity check: lists the 4 tables
```

Credentials (lab only — never reuse):

| Engine | Host:Port | Admin account | Low-priv app account | App database |
|--------|-----------|---------------|----------------------|--------------|
| MySQL | `127.0.0.1:3306` | `root` / `Str0ng!Passw0rd` | `webapp` / `WebApp!123` | `webappdb` |
| PostgreSQL | `127.0.0.1:5432` | `postgres` / `Str0ng!Passw0rd` | `webapp` / `WebApp!123` | `webappdb` |
| MSSQL | `127.0.0.1:1433` | `sa` / `Str0ng!Passw0rd` | `webapp` / `WebApp!123` | `webappdb` |
| SQLite | `sqlite/webapp.db` | *(none — file only)* | *(none)* | the file |

### Network diagram

```
                         host  (127.0.0.1)
   +-------------------------------------------------------------+
   |  db clients: mysql / psql / sqlcmd / sqlite3                 |
   |      |            |             |              |             |
   |   :3306         :5432         :1433        sqlite/webapp.db  |
   +------|------------|-------------|--------------|-------------+
          v            v             v              v
    [ m05-mysql ] [ m05-postgres ] [ m05-mssql ]  (local file,
      MySQL 8.0     PostgreSQL 16    SQL Server     no server)
                                     2022
                                      ^
                                      | one-shot seed
                               [ m05-mssql-init ] (exits)

   All container ports are published on 127.0.0.1 only.
```

## Exercises

Work in order. Each exercise states a **measurable success condition** — a specific value, column,
version string or flag you must produce. Solutions are in `../answers/`; do not read them first.

### Exercise 1 — Fingerprint every engine (version + identity)

Connect to each of the four engines with its CLI client and, using the *correct function for that
dialect*, retrieve the engine version, the current user, and the current database.

**Success condition:** you can report, for each engine, a single line containing its version string
(e.g. the MySQL `8.0.x`, PostgreSQL `16.x`, MSSQL `Microsoft SQL Server 2022`, and SQLite `3.x`
values) and the connected user/database — and you can state which version/user function each engine
required and which ones errored when used on the wrong engine.

### Exercise 2 — Enumerate schemas and tables

On MySQL, PostgreSQL and MSSQL, list the databases/schemas and then the **tables of `webappdb`** using
`information_schema` (and note the native shortcut for each — `SHOW`, `\dt`, `sys.objects`). On SQLite,
list the tables from `sqlite_master`.

**Success condition:** for all four engines you produce the four application table names —
`customers`, `products`, `orders`, `app_secrets` — and you can point to `webappdb` (or the SQLite file)
among the engine's built-in schemas.

### Exercise 3 — Enumerate the `customers` columns

For each engine, enumerate the **columns of the `customers` table** (name and data type), using
`information_schema.COLUMNS` on MySQL/PostgreSQL, `sys.columns` on MSSQL, and `PRAGMA table_info` on
SQLite.

If you did not install `sqlcmd` on the host, run it from inside the container for the MSSQL steps:

```bash
docker exec -it m05-mssql /opt/mssql-tools18/bin/sqlcmd \
  -S localhost -U sa -P 'Str0ng!Passw0rd' -No -d webappdb -Q "SELECT 1"
```

**Success condition:** you list, for each engine, at least the columns `username`, `email` and
`password_hash` with their declared types, and you can name which catalog/command you used per engine.

### Exercise 4 — Retrieve a specific seeded value

Using the column names you enumerated in Exercise 3, read the **email and password hash of the
customer `mdiaz`** from each engine.

**Success condition:** you retrieve `mdiaz@shop.lab` and `mdiaz`'s `password_hash` from at least MySQL,
PostgreSQL and SQLite (and MSSQL if it is running), demonstrating the enumerate-then-read workflow.

### Exercise 5 — Extract the planted flag row

Each engine's `app_secrets` table holds a row labelled `module-05-flag`. Read its `secret_value` on
every engine.

**Success condition:** you produce all available flags:
`FLAG{mysql_information_schema_unlocked}`, `FLAG{postgres_pg_catalog_unlocked}`,
`FLAG{mssql_sys_objects_unlocked}`, `FLAG{sqlite_master_unlocked}`. Note that the flag differs per
engine — proof you really queried each backend, not the same one four times.

### Exercise 6 — Enumerate users and privileges

Determine, on MySQL, PostgreSQL and MSSQL, (a) the list of accounts/roles the engine knows and
(b) whether the `webapp` account is an administrator/superuser. Connect **as `webapp`** and confirm
what it can and cannot do (e.g. can it read `app_secrets`? can it see other databases' tables?).

**Success condition:** you state, with evidence, that `webapp` is a non-superuser limited to `webappdb`
(for SQLite, explain why this question does not apply), and you can name the admin account on each
engine (`root` / `postgres`+superuser roles / `sa`).

### Exercise 7 — Translate one enumeration across all dialects (capstone)

Write a **single query per engine** that returns one string combining the current user and the
`module-05-flag` secret value, honouring each dialect's concatenation and row-limiting syntax
(`CONCAT`/`||`/`+`, `LIMIT`/`TOP`). Produce the four working statements and their output. For SQLite,
substitute a literal where "current user" has no meaning and explain why.

**Success condition:** four engine-specific one-line queries that each emit `"<identity> | FLAG{...}"`,
plus a short note on exactly which tokens you had to change between engines (this is the Module 06
payload-translation skill in miniature).

## Teardown

```bash
cd lab/
docker compose down -v        # stop containers and DELETE all seeded data/volumes
rm -f sqlite/webapp.db        # remove the local SQLite file
```

`down -v` removes the anonymous data volumes so a later `up -d` re-seeds from scratch. To reset only
SQLite, delete `sqlite/webapp.db` and rebuild it with the Setup command.

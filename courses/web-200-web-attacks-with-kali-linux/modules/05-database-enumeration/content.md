# Database Enumeration

Course: WEB-200 (Web Attacks with Kali Linux) · Module 05 · Level 200 (OSWA)

> Behind almost every web application is a relational database, and the single most valuable thing an
> attacker extracts through an injection flaw is not the data first — it is the **shape** of the data:
> which databases exist, which tables and columns they hold, which account the app connects as, and
> what that account is allowed to do. This module builds that mental model directly. You will stand up
> real **MySQL/MariaDB, PostgreSQL, Microsoft SQL Server and SQLite** engines locally and learn to
> enumerate each one's structure through its **system catalog** (`information_schema`, `pg_catalog`,
> `sys.objects`/`sys.columns`, `sqlite_master`), using legitimate client connections. You will also map
> the **dialect differences** — string concatenation, comment styles, version and user functions,
> row-limiting syntax, stacked queries — that decide exactly how an injection payload has to be written
> for a given backend. This is the *knowledge* module that the next one, **SQL Injection (SQLi)**,
> turns into an attack. Here you run the enumeration queries honestly, against databases you own, so
> that when you later inject them through a vulnerable parameter you already know what to ask for and
> what the answer should look like. Everything runs on `localhost`.

## Learning objectives

By the end of this module you can:

1. Describe the role of the **relational database tier** behind a web application and explain why an
   assessor enumerates database *structure* (catalog metadata) before touching the data itself.
2. Identify the four backend engines a web assessor commonly meets — **MySQL/MariaDB, PostgreSQL,
   Microsoft SQL Server (MSSQL) and SQLite** — recognise fingerprint clues for each, and state where
   **MongoDB / NoSQL** fits outside this model.
3. Query each engine's **system catalog** to enumerate databases/schemas, tables, columns, the current
   user and the current database: `information_schema`, PostgreSQL's `pg_catalog`, MSSQL's
   `sys.objects`/`sys.columns`, and SQLite's `sqlite_master`.
4. Enumerate **users and privileges** on each engine and reason about what a least-privileged
   application account should and should not be able to read.
5. Map the **dialect differences** (string concatenation, comment markers, version/user functions,
   `LIMIT` vs `TOP`/`OFFSET…FETCH`, stacked-query support) that change how the same enumeration must be
   expressed per engine — the groundwork for crafting injection payloads in Module 06.
6. Explain the **defensive** side: least-privilege database accounts, restricting metadata access,
   query logging/monitoring, and network segmentation of the database tier.

## Background

### Where the database sits, and why its structure is the prize

A typical web application is three tiers: a browser, an **application server** that runs the code, and
a **database server** that stores state. The app connects to the database with a fixed set of
credentials and issues SQL on behalf of every user:

```
  [ browser ] --HTTP--> [ app server ] --SQL over TCP--> [ database engine ]
                         (one DB account                  (schemas, tables,
                          for all users)                   columns, rows)
```

When an injection flaw (Module 06) lets you influence that SQL, the data you can reach is bounded by
two things: **what the schema contains** and **what the app's database account is allowed to do**.
So the first move of a competent assessor is enumeration, not extraction:

1. **Which engine is it?** MySQL, PostgreSQL, MSSQL, SQLite each speak a different dialect; you cannot
   write a working payload until you know which.
2. **What is the current user and database?** It tells you the blast radius and whether you are a
   low-privilege app account or an over-privileged admin.
3. **What databases/schemas, tables and columns exist?** This is the map. You read it from the
   engine's own **system catalog**.
4. **What can this account do?** Read other schemas? Write files? Run stacked queries? That decides
   how far an injection can be pushed.

Every engine exposes its own structure through queryable metadata — it has to, so that tools and the
engine itself can introspect. That same metadata is what an attacker reads. Knowing it cold, from
honest queries, is what makes you fast and accurate under injection constraints later.

### The engines an assessor meets

| Engine | Typical stack | Default port | System catalog you will use | Fingerprint clues |
|--------|---------------|--------------|------------------------------|--------------------|
| **MySQL / MariaDB** | LAMP, PHP, WordPress, many Java apps | 3306 | `information_schema` (plus `mysql` db) | backtick quoting `` ` ``, `#` comments, `@@version` often contains `-MariaDB`, errors mention "You have an error in your SQL syntax" |
| **PostgreSQL** | Django, Rails, Node, Go stacks | 5432 | `information_schema` **and** `pg_catalog` | `::` casts, `||` concat only, errors mention `pg_` / `PG::`, `version()` says "PostgreSQL 16.x" |
| **MSSQL (SQL Server)** | ASP.NET / .NET, Windows estates | 1433 | `information_schema`, `sys.objects`, `sys.columns`, `sys.databases` | `[bracket]` quoting, `TOP n`, `@@VERSION` says "Microsoft SQL Server", errors mention "Incorrect syntax near" |
| **SQLite** | Embedded, mobile, small apps, single-file stores | n/a (file) | `sqlite_master` (and `PRAGMA`) | one `.db`/`.sqlite` file, no server/port, `sqlite_version()`, no users/roles |

All but SQLite implement the SQL-standard `information_schema`, which makes it the single most useful
cross-engine enumeration target. But each engine also has native catalogs that expose more (and that
sometimes remain reachable when `information_schema` is restricted), so you learn both.

> **NoSQL / MongoDB — a note.** MongoDB, Redis, Elasticsearch and similar stores are **not** relational
> and have no SQL dialect or `information_schema`. Enumeration there means listing databases
> (`show dbs`), collections (`db.getCollectionNames()`) and sampling documents to infer the (schema-less)
> structure, and the injection class is **NoSQL injection** (operator injection like `{"$ne": null}`),
> not SQLi. This module is about the relational engines; recognise a NoSQL backend by its port/driver
> (e.g. 27017/`mongodb://`) and know that the relational catalog techniques below do not apply to it.

### The system catalog, per engine

```
  information_schema  (standard; MySQL, PostgreSQL, MSSQL)
    SCHEMATA          -> databases / schemas
    TABLES            -> tables and views
    COLUMNS           -> columns, data types, nullability
    (MySQL adds USER_PRIVILEGES, SCHEMA_PRIVILEGES, TABLE_PRIVILEGES)

  PostgreSQL native:  pg_catalog
    pg_database, pg_namespace (schemas), pg_class (tables), pg_attribute (columns),
    pg_roles / pg_user (roles), pg_tables (convenience view)

  MSSQL native:       sys.*
    sys.databases, sys.schemas, sys.objects (type='U' = user table),
    sys.columns, sys.server_principals / sys.database_principals (logins/users)

  SQLite:             sqlite_master   (+ PRAGMA)
    rows of type 'table'/'index' with name and the full CREATE SQL,
    PRAGMA table_info(<table>) -> columns
```

The pattern is identical everywhere even though the names differ: **list schemas → list tables in a
schema → list columns in a table → read the rows you now know how to address.** That four-step rhythm
is what you internalise in the lab.

### Dialect differences that decide a payload

The same logical query is written differently per engine. These are the differences that most often
decide whether an injection string works, so learn them as a set:

| Concern | MySQL / MariaDB | PostgreSQL | MSSQL | SQLite |
|---------|-----------------|------------|-------|--------|
| **Version** | `SELECT VERSION();` / `@@version` | `SELECT version();` | `SELECT @@VERSION;` | `SELECT sqlite_version();` |
| **Current user** | `SELECT CURRENT_USER();` / `USER()` | `SELECT current_user;` | `SELECT SYSTEM_USER;` / `CURRENT_USER` | *(no users)* |
| **Current database** | `SELECT DATABASE();` | `SELECT current_database();` | `SELECT DB_NAME();` | `PRAGMA database_list;` |
| **String concat** | `CONCAT('a','b')` (no `||` by default) | `'a' \|\| 'b'` or `CONCAT` | `'a' + 'b'` or `CONCAT` | `'a' \|\| 'b'` |
| **Comment to end of line** | `-- ` (needs trailing space) or `#` | `-- ` | `-- ` | `-- ` |
| **Inline/block comment** | `/* ... */` | `/* ... */` | `/* ... */` | `/* ... */` |
| **Limit N rows** | `LIMIT 5` / `LIMIT 5 OFFSET 10` | `LIMIT 5 OFFSET 10` | `TOP 5` or `OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY` | `LIMIT 5 OFFSET 10` |
| **Stacked queries** (`; q2`) | usually **no** via `mysqli` (one statement) | often **yes** | **yes** | depends on driver |
| **Cast to string** | `CAST(x AS CHAR)` | `x::text` / `CAST(x AS text)` | `CAST(x AS varchar)` | `CAST(x AS TEXT)` |

Two consequences matter for later:

- **Concatenation and `LIMIT`/`TOP`** change how you fold many rows into one injectable response and
  how you page through results — central to UNION-based and error-based SQLi.
- **Stacked queries** (ending one statement and appending another after `;`) are a MSSQL/Postgres
  staple and usually unavailable on MySQL via common PHP drivers — which is why the same app on two
  backends offers very different attack surface.

### Users, privileges and least privilege

A well-run app connects with an account that can only `SELECT`/`INSERT`/`UPDATE` the tables it needs.
A badly-run app connects as `root`/`sa`/a superuser, so an injection immediately yields the whole
server. Enumerating privileges tells you which world you are in:

```
  MySQL     SHOW GRANTS;  SELECT * FROM information_schema.USER_PRIVILEGES;
  Postgres  \du  (psql)   SELECT * FROM information_schema.role_table_grants WHERE grantee=current_user;
  MSSQL     SELECT * FROM fn_my_permissions(NULL,'DATABASE');  SELECT IS_SRVROLEMEMBER('sysadmin');
  SQLite    (no accounts — file permissions are the only control)
```

## Technique walkthroughs

Each walkthrough below runs against the lab containers (next section). Hostnames assume the
`docker compose` setup; all are on `localhost` with mapped ports.

### 1. Fingerprint the engine and read its version and identity

**What:** confirm which engine you are talking to and who you are.
**Why it works:** every engine answers a version/identity query, but each uses *different* function
names — so the query that succeeds is itself the fingerprint.

```bash
# MySQL  (client: mysql)
mysql -h 127.0.0.1 -P 3306 -u webapp -pWebApp!123 -e \
  "SELECT VERSION() AS version, CURRENT_USER() AS whoami, DATABASE() AS db;"

# PostgreSQL  (client: psql)
PGPASSWORD='WebApp!123' psql -h 127.0.0.1 -p 5432 -U webapp -d webappdb -c \
  "SELECT version(), current_user, current_database();"

# MSSQL  (client: sqlcmd)
sqlcmd -S 127.0.0.1,1433 -U sa -P 'Str0ng!Passw0rd' -No -Q \
  "SELECT @@VERSION; SELECT SYSTEM_USER AS whoami, DB_NAME() AS db;"

# SQLite  (client: sqlite3, local file)
sqlite3 webapp.db "SELECT sqlite_version();"
```

Expected: MySQL reports e.g. `8.0.40`; PostgreSQL `PostgreSQL 16.x`; MSSQL `Microsoft SQL Server 2022`;
SQLite a `3.x` string. Note that `@@version` vs `version()` vs `sqlite_version()` is the same
information behind three incompatible spellings — exactly the problem an injection payload has to solve.

### 2. Enumerate databases / schemas

**What:** list every database or schema the engine hosts.
**Why it works:** the catalog lists schemas by design; even a limited account can usually see the
schema list even when it cannot read every table.

```sql
-- MySQL
SELECT schema_name FROM information_schema.SCHEMATA;
-- or the shortcut:  SHOW DATABASES;

-- PostgreSQL (databases are top-level; schemas live inside one database)
SELECT datname FROM pg_database WHERE datistemplate = false;   -- databases
SELECT schema_name FROM information_schema.schemata;            -- schemas in current db
-- psql shortcuts:  \l  (databases)   \dn  (schemas)

-- MSSQL
SELECT name FROM sys.databases;
SELECT schema_name FROM information_schema.schemata;

-- SQLite (a connection is a single database file; "schemas" = attached files)
PRAGMA database_list;
```

Expected: you can point to the application's own schema (`webappdb` in the lab) among the engine's
built-in ones (`mysql`/`sys`/`performance_schema`, `pg_catalog`/`public`, `master`/`msdb`/`tempdb`).

### 3. Enumerate tables within a schema

**What:** list the tables (and views) in the target schema.
**Why it works:** `information_schema.TABLES` (or the native catalog) is a row-per-table inventory you
can filter by schema.

```sql
-- MySQL  (filter to the app schema)
SELECT table_name FROM information_schema.TABLES
WHERE table_schema = 'webappdb';

-- PostgreSQL  (user tables live in schema 'public' by default)
SELECT table_name FROM information_schema.tables
WHERE table_schema = 'public' AND table_type = 'BASE TABLE';
-- native:  SELECT relname FROM pg_class WHERE relkind='r';

-- MSSQL  (type 'U' = user table)
SELECT name FROM sys.objects WHERE type = 'U';
-- or:     SELECT table_name FROM information_schema.tables;

-- SQLite
SELECT name FROM sqlite_master WHERE type = 'table';
-- .tables  also works in the sqlite3 shell
```

Expected: the lab's application tables — `customers`, `products`, `orders`, and the deliberately
sensitive `app_secrets` — appear in each engine.

### 4. Enumerate columns of a table

**What:** list each column, its type and nullability, for a chosen table.
**Why it works:** `information_schema.COLUMNS` (or `sys.columns` / `PRAGMA table_info`) is the
row-per-column inventory. Knowing exact column names is what lets you later select the right data
through an injection with no error messages to guide you.

```sql
-- MySQL
SELECT column_name, data_type, is_nullable
FROM information_schema.COLUMNS
WHERE table_schema = 'webappdb' AND table_name = 'customers'
ORDER BY ordinal_position;

-- PostgreSQL
SELECT column_name, data_type, is_nullable
FROM information_schema.columns
WHERE table_name = 'customers' ORDER BY ordinal_position;

-- MSSQL (join sys.columns to the object)
SELECT c.name, t.name AS type
FROM sys.columns c
JOIN sys.types t ON c.user_type_id = t.user_type_id
WHERE c.object_id = OBJECT_ID('dbo.customers');

-- SQLite
PRAGMA table_info(customers);
```

Expected: the `customers` columns including `username`, `email` and `password_hash`. You now know how
to address those columns by name — which is precisely what you will do blind, through a parameter, in
Module 06.

### 5. Read targeted data now that you know the schema

**What:** retrieve a specific value using the column names you enumerated.
**Why it works:** enumeration turned an unknown store into addressable columns; reading is now trivial.

```sql
-- the specific seeded customer (same logic on every engine; row-limit syntax differs)
-- MySQL / PostgreSQL / SQLite
SELECT username, email, password_hash FROM customers WHERE username = 'mdiaz';

-- MSSQL (TOP instead of LIMIT when you want to cap rows)
SELECT TOP 1 username, email, password_hash FROM customers WHERE username = 'mdiaz';

-- the planted "flag" row in the sensitive table
SELECT label, secret_value FROM app_secrets;      -- MySQL / Postgres / SQLite
SELECT label, secret_value FROM dbo.app_secrets;  -- MSSQL
```

Expected: `mdiaz`'s email/hash, and the engine's planted `FLAG{...}` value from `app_secrets`. This
closes the loop: fingerprint → schemas → tables → columns → the exact value.

### 6. Enumerate users and privileges

**What:** list the accounts the engine knows and what the current account may do.
**Why it works:** privilege metadata is itself queryable; it tells you whether an injection here is a
data leak or a full server compromise.

```sql
-- MySQL
SELECT user, host FROM mysql.user;             -- all accounts (needs privilege)
SHOW GRANTS FOR CURRENT_USER();                -- what *I* can do
SELECT * FROM information_schema.USER_PRIVILEGES;

-- PostgreSQL
SELECT rolname, rolsuper, rolcreatedb FROM pg_roles;   -- roles and superuser flag
SELECT grantee, table_name, privilege_type
FROM information_schema.role_table_grants WHERE grantee = current_user;

-- MSSQL
SELECT name, type_desc FROM sys.server_principals;     -- logins
SELECT IS_SRVROLEMEMBER('sysadmin') AS am_i_sa;        -- 1 = full control
SELECT * FROM fn_my_permissions(NULL, 'DATABASE');     -- my DB-level perms

-- SQLite: no accounts. Access == OS file permissions on the .db file.
```

Expected: you can tell the low-privilege `webapp` account apart from the admin (`root`/`sa`/superuser),
and show that `webapp` is *not* a superuser — the least-privilege outcome Module 06 will try (and in a
well-configured app, fail) to escape.

### 7. Translate one enumeration across dialects (the Module 06 bridge)

**What:** write the *same* result four ways, honouring each dialect, as you would inside an injection.
**Why it works:** an injected payload cannot pick the engine — you must match it. Practising the
translation now makes payload-writing mechanical later.

```sql
-- "give me the current user and the first secret, as one string"
-- MySQL
SELECT CONCAT(CURRENT_USER(), ' | ', (SELECT secret_value FROM app_secrets LIMIT 1));
-- PostgreSQL
SELECT current_user || ' | ' || (SELECT secret_value FROM app_secrets LIMIT 1);
-- MSSQL
SELECT SYSTEM_USER + ' | ' + (SELECT TOP 1 secret_value FROM app_secrets);
-- SQLite
SELECT (SELECT 'file') || ' | ' || (SELECT secret_value FROM app_secrets LIMIT 1);
```

Expected: four different strings of SQL producing the same shape of answer. The differences here —
`CONCAT` vs `||` vs `+`, `LIMIT` vs `TOP` — are exactly the edits you will make to a UNION payload when
you discover which backend you are facing.

## Tools reference

| Tool | Pinned version | Role | Key flags / actions | One-line example |
|------|----------------|------|---------------------|------------------|
| `mysql` CLI | 8.0.x (Kali `default-mysql-client`/`mariadb-client`) | MySQL/MariaDB client | `-h` host, `-P` port, `-u` user, `-p` password (no space), `-e` run query, `-N`/`-B` script output | `mysql -h 127.0.0.1 -u webapp -pWebApp!123 -e 'SHOW DATABASES;'` |
| `psql` CLI | 16.x (Kali `postgresql-client`) | PostgreSQL client | `-h -p -U -d`, `-c` run query, `\l \dn \dt \d` meta-commands, `PGPASSWORD` env | `PGPASSWORD=… psql -h 127.0.0.1 -U webapp -d webappdb -c '\dt'` |
| `sqlcmd` | 18.x (`mssql-tools18`) | MSSQL client | `-S host,port`, `-U -P`, `-Q` run+exit, `-No` trust server cert, `GO` batch separator | `sqlcmd -S 127.0.0.1,1433 -U sa -P '…' -No -Q 'SELECT @@VERSION;'` |
| `sqlite3` | 3.40+ (Kali `sqlite3`) | SQLite client | `<file> "<sql>"`, `.tables`, `.schema`, `PRAGMA table_info()` | `sqlite3 webapp.db '.tables'` |
| `docker compose` | v2.x | Bring the lab engines up/down | `up -d`, `down -v`, `ps`, `logs` | `docker compose up -d` |
| `information_schema` | n/a (in-engine) | Cross-engine metadata catalog | `SCHEMATA`, `TABLES`, `COLUMNS`, `*_PRIVILEGES` | `SELECT table_name FROM information_schema.tables;` |

> Install the clients on Kali with `sudo apt install default-mysql-client postgresql-client sqlite3`;
> `sqlcmd` comes from Microsoft's `mssql-tools18` package (or run it from inside the MSSQL container).
> You do not need the full database servers installed on the host — the containers provide them.

## Common pitfalls

- **Using the wrong version/user function.** `@@version` on PostgreSQL or `version()` on MSSQL errors
  out. The function that works *is* the fingerprint — let the error tell you the engine.
- **Assuming `||` means concatenation everywhere.** In MySQL (default `sql_mode`) `||` is logical OR,
  not concatenation; you need `CONCAT()`. In MSSQL concatenation is `+`. Mixing these up is the most
  common reason a translated payload silently returns the wrong thing.
- **Confusing "database" and "schema" on PostgreSQL.** A psql connection is scoped to one *database*;
  user tables usually live in the `public` *schema*. `information_schema` shows the current database
  only — you cannot see another database's tables without reconnecting to it.
- **Forgetting MySQL's `-p` quirk.** `-p password` with a space treats `password` as the database name;
  the password must be attached (`-pSECRET`) or prompted. And a plaintext password on the command line
  is visible in process lists — fine in a lab, never on a shared host.
- **MSSQL TLS errors.** `sqlcmd` 18 defaults to encrypted connections and will refuse a self-signed
  dev certificate; pass `-No` (trust server certificate) in the lab.
- **Case and quoting differences.** PostgreSQL folds unquoted identifiers to lower case; MySQL table
  name case-sensitivity depends on the host filesystem; MSSQL uses `[brackets]`, MySQL backticks,
  standard SQL double quotes. A payload that works on one can break on another over quoting alone.
- **Over-reading privileges.** Being able to *see* a table in `information_schema` does not mean you can
  `SELECT` its rows. The catalog lists structure; grants control data access. Check both.
- **Treating SQLite like a server.** SQLite has no users, no network port and no privilege model — a
  single file. Its "enumeration" is `sqlite_master` and `PRAGMA`, and its only access control is OS
  file permissions.

## Detection and mitigation

Enumeration is reconnaissance against the database tier. These are the controls that limit what an
attacker (through an injection flaw) can learn or reach — and the signals that reveal the attempt.

**Least-privilege database accounts.** The single highest-value control. The application should connect
as an account with the *minimum* rights it needs: `SELECT`/`INSERT`/`UPDATE` on only its own tables,
never `root`/`sa`/superuser, no `FILE`/`xp_cmdshell`/`COPY … PROGRAM`, no DDL in production. Then even a
full injection is bounded to the app's own data, stacked queries have nothing extra to reach, and
privilege enumeration returns a short, harmless list. Give each application its own account and schema.

**Restrict metadata access.** `information_schema` and native catalogs are hard to remove, but you can
reduce what a low-privilege account sees: most engines already hide tables the account has no rights to
from `information_schema`, so correct grants automatically shrink the visible catalog. On PostgreSQL,
revoke `PUBLIC` access to schemas the app account does not use and avoid granting broad `pg_read_*`
roles. On MSSQL, do not add the app login to `sysadmin` or `db_owner`; deny `VIEW ANY DEFINITION` where
feasible. The goal is that enumerating the catalog as the app account reveals only the app's own schema.

**Query logging and monitoring.** Enumeration has a recognisable footprint: bursts of reads against
`information_schema`/`pg_catalog`/`sys.*`, `UNION`-shaped queries, repeated near-identical statements
with a single changing literal, and references to catalog objects the application code never queries.
Enable the engine's audit/log facility (MySQL general/audit log, PostgreSQL `log_statement` /
`pgAudit`, MSSQL SQL Server Audit / Extended Events) and alert on catalog access from the application
account, on error-rate spikes (error-based SQLi is noisy), and on statements the ORM would never emit.
Database Activity Monitoring (DAM) tools and a SIEM rule for "`information_schema` read by the web app
account" catch most automated enumeration.

**Network segmentation of the database tier.** The database should never be reachable from the
internet or from the user-facing network. Put it on an isolated subnet/VLAN that accepts connections
only from the application servers, bind the engine to that interface (not `0.0.0.0`), and enforce it
with host and network firewalls plus the engine's own host-based access rules (MySQL account `host`
component, PostgreSQL `pg_hba.conf`, MSSQL firewall rules). Segmentation means that even if an attacker
learns the full schema, they still cannot connect to the database directly — they are confined to
whatever the injected application query allows.

**Supporting controls.** Use parameterised queries/ORMs so enumeration cannot be injected in the first
place (Module 06), return generic errors so the engine and schema do not leak through messages, and
encrypt sensitive columns at rest so that a successful read of `app_secrets`-style data yields
ciphertext rather than plaintext.

As an assessor, assume the engine logs your catalog queries. Enumerate deliberately, note when you
touched `information_schema`/`sys.*`, and prefer precise targeted reads over broad catalog dumps when
log hygiene matters to the engagement.

## Key takeaways

- The first job against a database is enumerating its **structure and your privileges**, not grabbing
  data — the schema map and the account's rights define everything you can do next.
- Four engines dominate web backends — **MySQL/MariaDB, PostgreSQL, MSSQL, SQLite** — and each exposes
  its structure through a **system catalog**: standard `information_schema`, plus native `pg_catalog`,
  `sys.objects`/`sys.columns`, and `sqlite_master`.
- Enumeration follows one rhythm everywhere: **version/identity → schemas → tables → columns → read**,
  and privileges alongside — only the function and catalog names change.
- **Dialect differences** (`VERSION()`/`@@VERSION`/`sqlite_version()`, `CONCAT` vs `||` vs `+`,
  `LIMIT` vs `TOP`/`OFFSET…FETCH`, comment markers, stacked-query support) decide how the same request
  is written per engine — the direct bridge to writing SQLi payloads in Module 06.
- **MongoDB/NoSQL** has no SQL catalog; recognise it by port/driver and treat it as a different
  (NoSQL-injection) problem entirely.
- Defence centres on **least-privilege DB accounts**, **restricting catalog visibility**, **query
  logging/monitoring**, and **network-segmenting the database tier** so that even full schema knowledge
  does not grant direct access.

## Further reading

- MySQL Reference Manual — *INFORMATION_SCHEMA Tables*:
  https://dev.mysql.com/doc/refman/8.0/en/information-schema.html
- PostgreSQL Documentation — *The Information Schema* and *System Catalogs*:
  https://www.postgresql.org/docs/current/information-schema.html ·
  https://www.postgresql.org/docs/current/catalogs.html
- Microsoft Docs — *System catalog views (Transact-SQL)* (`sys.objects`, `sys.columns`, `sys.databases`):
  https://learn.microsoft.com/en-us/sql/relational-databases/system-catalog-views/catalog-views-transact-sql
- SQLite Documentation — *The sqlite_master table* and *PRAGMA statements*:
  https://www.sqlite.org/schematab.html · https://www.sqlite.org/pragma.html
- OWASP Web Security Testing Guide — *Testing for SQL Injection* / *Database Fingerprinting*:
  https://owasp.org/www-project-web-security-testing-guide/
- PortSwigger Web Security Academy — *SQL injection cheat sheet* (per-dialect syntax reference):
  https://portswigger.net/web-security/sql-injection/cheat-sheet
- OWASP — *SQL Injection Prevention Cheat Sheet* (least privilege, parameterisation):
  https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- MITRE ATT&CK — T1190 *Exploit Public-Facing Application*; CWE-89 *SQL Injection*:
  https://attack.mitre.org/techniques/T1190/ · https://cwe.mitre.org/data/definitions/89.html

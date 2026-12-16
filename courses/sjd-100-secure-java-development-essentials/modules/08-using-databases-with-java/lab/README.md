# Lab: Using Databases with Java

Course: SJD-100, Module 08

## Goal

Start from a tiny Java app whose database layer builds SQL by **string
concatenation**, demonstrate a **benign SQL injection against your own local
database** (an authentication bypass, and a UNION that leaks a canary marker row
you planted yourself), then fix each flaw with **parameterized queries
(`PreparedStatement` + bound parameters)** and an **allowlist** for the one
dynamic identifier. Success = the injection no longer works **and** every
legitimate query still works, proven by the pinned JUnit tests.

This is a **build-then-fix** lab: the project compiles and runs as shipped, and
three tests fail on purpose. You turn every red test green **without** weakening
the assertions.

Everything runs on **your own machine**: a local Docker PostgreSQL container and
a local Java project. No network, no external or third-party systems. The only
"secret" is a harmless marker string (`LAB-MARKER-7F3A2B9E`) seeded by the lab.

## Requirements

- **Temurin (Eclipse Adoptium) JDK 21 LTS** — pinned. Check with `java -version`.
- **Maven 3.9.x** — pinned. Check with `mvn -v`.
- **Docker** with the **Compose** plugin — check with `docker compose version`.
- The project in [`sqli-dao-app/`](sqli-dao-app/). Pinned pieces:
  - PostgreSQL **`postgres:16.4-alpine`** (image tag pinned in `docker-compose.yml`)
  - PostgreSQL JDBC driver **42.7.4**, JUnit **5.10.2** (declared in `pom.xml`)
  - SpotBugs **4.8.5.0** + FindSecBugs **1.13.0** (the SAST tool, Exercise 5)
- Roughly 200 MB for the Maven cache plus the PostgreSQL image; a few minutes on
  the first build/pull. No other host resources needed.

## Project layout

```
sqli-dao-app/
  pom.xml                                  pinned toolchain + JDBC driver + JUnit
  docker-compose.yml                       PostgreSQL 16.4 (image tag pinned)
  db/init.sql                              schema, benign seed data, app_user role
  src/main/java/com/example/jdbcsec/
      Db.java                              opens a JDBC connection as app_user (no SQL here)
      Product.java                         a products row (record)
      UserDao.java                         concatenated login query        (Ex 1, CWE-89)
      ProductDao.java                      concatenated LIKE + ORDER BY     (Ex 2, Ex 3, CWE-89)
      App.java                             console demo of the vulnerable behaviour
  src/test/java/com/example/jdbcsec/
      UserDaoTest.java                     Ex 1 success condition
      ProductDaoTest.java                  Ex 2 + Ex 3 success conditions
```

## Data flow

```
   your crafted input                                 app_user role (LEAST PRIVILEGE)
   (benign, local)                                     SELECT only; no DROP/INSERT
          |                                                      |
          v                                                      v
   +--------------+   concatenated SQL   +-----------+   JDBC   +--------------------+
   | App / tests  |--------------------->|  UserDao  |--------->|  PostgreSQL 16.4   |
   +--------------+                      | ProductDao|          |  (local Docker)    |
          ^                              +-----------+          |  users / products  |
          |   results (a role, rows)          |                |  secret_notes      |
          +-----------------------------------+                |   -> LAB-MARKER...  |
                                                               +--------------------+
   Ex 1: ' OR '1'='1' --        -> auth bypass (returns a role with no valid password)
   Ex 2: ' UNION SELECT ... --  -> leaks the LAB-MARKER canary through product search
   Ex 3: ORDER BY <attacker>    -> identifier injection (cannot be bound; needs an allowlist)
   Fix : PreparedStatement + bound params (Ex 1, 2) and an ORDER BY allowlist (Ex 3)
```

## Setup

```
cd sqli-dao-app

# 1. Start the local database (pulls postgres:16.4-alpine on first run) and seed it.
docker compose up -d
docker compose ps          # wait until the db service shows "healthy"

# 2. Build and watch the target tests FAIL (this is expected on day one).
mvn test

# 3. Optional: run the console demo to SEE the vulnerable behaviour.
mvn -q compile exec:java
```

On the shipped code, `mvn test` fails `authBypassIsBlocked`,
`searchWithApostropheWorks`, `unionInjectionCannotExtractMarker`, and
`sortColumnIsAllowlisted`, while `legitimateLoginSucceeds`, `wrongPasswordFails`,
and `legitimateSearchWorks` pass. The demo prints a role for the bypass login and
prints the `LAB-MARKER-7F3A2B9E` canary through the product search. Your job is to
turn every red test green **without** editing the tests.

> If `mvn test` fails with a connection error, the database is not up yet. Run
> `docker compose ps` and wait for `healthy`. To point at a DB elsewhere, set
> `DB_URL`, `DB_USER`, `DB_PASSWORD` (see `Db.java`).

## Exercises

Fix only the `src/main` DAOs. Do not edit the tests — they are the specification.
Run `mvn test` after each exercise to watch the relevant test turn green.

### Exercise 1 — Observe, then fix the authentication bypass (CWE-89)

**Scenario.** `UserDao.authenticate` concatenates the username and password into
the SQL. The payload `' OR '1'='1' --` makes the WHERE clause always true.

**Task.**
1. First *observe* the flaw: run the demo (or
   `dao.authenticate("' OR '1'='1' --", "anything")`) and confirm a role comes
   back although no valid password was given.
2. Rewrite `authenticate` to use a `PreparedStatement` with the username and
   password as **bound parameters**. Keep the method signature.

**Success condition.** `UserDaoTest.authBypassIsBlocked` passes (the payload
returns empty) and `legitimateLoginSucceeds` / `wrongPasswordFails` stay green.

### Exercise 2 — Fix the UNION data-leak search (CWE-89)

**Scenario.** `ProductDao.searchByName` concatenates the term into a `LIKE`
pattern. The payload `' UNION SELECT id, body, 0 FROM secret_notes --` pulls the
`LAB-MARKER-7F3A2B9E` canary out through the product search. The same bug breaks
the legitimate term `O'Brien`.

**Task.** Rewrite `searchByName` to bind the **whole LIKE pattern**
(`"%" + term + "%"`) as a single `PreparedStatement` parameter.

**Success condition.** `ProductDaoTest.unionInjectionCannotExtractMarker` and
`searchWithApostropheWorks` pass, and `legitimateSearchWorks` stays green.

### Exercise 3 — Allowlist the dynamic sort column (CWE-89)

**Scenario.** `ProductDao.searchSorted` concatenates a caller-supplied column
into `ORDER BY`. A SQL identifier **cannot** be a bound parameter, so a prepared
statement alone will not help here.

**Task.** Keep the LIKE value bound (as in Exercise 2) and secure the sort column
with an **allowlist**: map the caller's choice to a known-good column name and
fall back to a safe default for anything unrecognised.

**Success condition.** `ProductDaoTest.sortColumnIsAllowlisted` passes: a known
column (`price_cents`) sorts correctly, and an unknown/malicious column falls
back to the default instead of erroring or injecting.

### Exercise 4 — Least privilege: contain what you cannot prevent

**Scenario.** Defense in depth: even with the fixes, prove that the app role
cannot reach data it has no business reading.

**Task.** Connect to the DB as the superuser and revoke the marker table from the
app role, then confirm the app still works for its real queries:

```
docker compose exec db psql -U postgres -d labdb \
  -c "REVOKE SELECT ON secret_notes FROM app_user;"
mvn test        # legitimate + injection tests still pass
```

Then (optionally) temporarily *un-fix* Exercise 2 and confirm the UNION now fails
with a permission error rather than leaking the marker — least privilege stopped
it even without the code fix. Re-apply the fix and
`GRANT SELECT ON secret_notes TO app_user;` to reset if you wish.

**Success condition.** You can explain, and show, that the app role has only the
privileges it needs, and that revoking the marker table blocks the UNION leak as
a second layer behind parameterization.

### Exercise 5 — Catch it with SAST (detection)

**Scenario.** You want CI to catch a concatenated query before it ships.

**Task.** On the *vulnerable* code (or after temporarily reverting a fix), run:

```
mvn spotbugs:check     # build fails; FindSecBugs reports SQL_INJECTION_JDBC
mvn spotbugs:gui       # inspect the finding visually
```

Note where FindSecBugs flags the tainted string reaching
`Statement.executeQuery`. Apply the parameterized fixes and confirm
`mvn spotbugs:check` reports clean.

**Success condition.** You can show one detection (a `SQL_INJECTION_JDBC`
finding) for the vulnerable code, and a clean SpotBugs run after the fixes.

## Teardown / reset

- `docker compose down -v` stops PostgreSQL and **deletes** its data; the next
  `docker compose up -d` re-seeds from `db/init.sql` (a full reset, including any
  GRANT/REVOKE you did in Exercise 4).
- `cd sqli-dao-app && mvn clean` removes `target/`. The source tree is unchanged.
- To restore the original vulnerable code, discard your edits with
  `git checkout -- .` (scoped to this lab folder).
- The Maven cache lives in `~/.m2`; delete it only to reclaim disk.

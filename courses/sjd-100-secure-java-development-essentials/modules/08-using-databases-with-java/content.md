# Using Databases with Java

Course: SJD-100, Module 08 · Level 100 (OSCC-SJD) · Builds on Module 01 (*Secure Coding Principles* —
trust boundaries, *validate input / encode output*, least privilege), Module 02 (*Error Handling and
Logging* — fail securely, do not leak internals), and especially Module 03 (*Input Validation* — allowlists,
canonicalization, and the honesty note that **injection is fixed at the output edge, not by validation**).
Assumes the course prerequisites: working knowledge of Java, and basic SQL and HTTP.

> **Scope and honesty.** This module is the "output edge" for the database: how a Java program hands data to
> a SQL engine safely. The one weakness we target is **SQL injection (CWE-89)** — the single most important
> database vulnerability — and the one authoritative fix, **parameterized queries**. We define SQL injection
> from first principles, show exactly why **string concatenation** is the root cause, and fix it with JDBC
> `PreparedStatement` and bound parameters in a tiny app you run on your own machine against a **local Docker
> PostgreSQL** database. We also cover the cases parameters do *not* cover (**dynamic identifiers** such as a
> sort column, fixed with an **allowlist**), how **ORMs/JPA** both help and reintroduce the risk, how
> **stored procedures** can be safe or unsafe, and why a **least-privilege database account** limits the
> damage when something slips through. The only "attack" is you sending your *own* app a crafted input and
> watching a benign marker row (`LAB-MARKER-7F3A2B9E`) come back where it should not. We do *not* cover
> encryption at rest, password hashing, connection-pool tuning, or NoSQL injection — those are out of scope
> for a 100-level module, and we say where each belongs. SQL injection is also an **input**-side concern:
> Module 03's validation is defense in depth that shrinks the attack surface, but it is **not** the fix. The
> fix is parameterization, every query, every time.

## Learning objectives

By the end of this module you should be able to:

1. Define **SQL injection (CWE-89)** and explain, with a concrete query, how untrusted input that is
   concatenated into SQL can change the query's **structure** (not just its data).
2. Explain the difference between a JDBC **`Statement`** (SQL built as one string) and a
   **`PreparedStatement`** with **bound parameters**, and why the latter makes injection structurally
   impossible for values.
3. Rewrite a vulnerable concatenated query as a parameterized query in Java, including a `LIKE` search, and
   prove with JUnit tests that an injection payload no longer works **and** legitimate queries still do.
4. Explain why a **dynamic identifier** (table or column name, sort direction) **cannot** be a bound
   parameter, and secure it with an **allowlist** instead.
5. Describe how **ORMs / JPA** prevent injection by default (parameter binding) and the two main ways
   developers reintroduce it (**JPQL/HQL** and **native-query** string concatenation), and how **stored
   procedures** can be safe or unsafe.
6. Apply **defense in depth** to the database: parameterization everywhere, **least-privilege DB accounts**,
   input validation (Module 03), SAST, and a WAF as an outer layer — and know which one is the real fix.

## Background

### How Java talks to a database: JDBC

**JDBC** (Java Database Connectivity) is the standard Java API for relational databases. Your code gets a
**`Connection`**, creates a statement object, sends SQL, and reads back a **`ResultSet`**. A **DAO**
(Data Access Object) is the ordinary name for a class that wraps these calls for one table or concept — the
lab has a `UserDao` and a `ProductDao`. JDBC gives you two ways to send a query, and the entire security of
this module turns on the difference between them:

- **`Statement`** — you build the **complete SQL as a single Java string** and send it. The database
  receives one block of text and parses *all* of it as SQL.
- **`PreparedStatement`** — you send a SQL **template** containing `?` **placeholders** (called **bind
  variables** or **parameters**), then set each value separately. The database parses the template **once**,
  with the placeholders as holes, and the values you bind are slotted in **as data** — never re-parsed as
  SQL.

```
  Statement (dangerous)                    PreparedStatement (safe)
  ┌─────────────────────────────┐          ┌────────────────────────────────────┐
  │ "SELECT ... WHERE u='"+in+"'"│          │ template: SELECT ... WHERE u = ?    │
  │          │                   │          │ value:    in   (sent separately)    │
  │          ▼ one string        │          │          │                          │
  │  [ parser sees it ALL ]      │          │          ▼                          │
  │  input can BECOME sql ───────┼──► BAD   │  parser sees the ? as one hole;      │
  └─────────────────────────────┘          │  the value can never be parsed as SQL│
                                            └────────────────────────────────────┘
```

### What SQL injection is (CWE-89)

**SQL injection** is a vulnerability where untrusted input is placed into a SQL statement in a way that lets
the input change the **structure** of the query — adding conditions, clauses, or whole new statements — not
merely the data the query operates on. It is catalogued as **CWE-89, "Improper Neutralization of Special
Elements used in an SQL Command"**, and it is the "Injection" entry (A03) of the OWASP Top 10. A successful
SQLi can **read** data it should not (confidentiality), **modify or delete** data (integrity), bypass
**authentication** (a login that always succeeds), and in some setups run OS-level commands (availability and
beyond).

The mechanism is a **confusion of code and data**. SQL text is *code*; the username someone typed is *data*.
When you paste the data into the code with string concatenation, the database has no way to tell which parts
you intended as structure and which as values — a single `'` in the input can end a string literal early and
let everything after it be read as SQL.

Three shapes you will meet (the lab demonstrates the first two):

- **Authentication bypass.** The payload makes a `WHERE` clause always true, so a login query returns a row
  without a valid password.
- **UNION-based extraction.** The payload appends `UNION SELECT ...` to pull rows from *other* tables into
  the result set.
- **Blind / boolean & time-based.** When results are not shown, the attacker infers data one bit at a time
  from whether the page behaves differently or responds slower. (Mentioned for completeness; not exercised
  here. The *fix* is identical — parameterize.)

There is also **second-order (stored) injection**: malicious SQL is stored safely, then later read back and
concatenated into a query unsafely. The lesson is that data is untrusted **by origin** — a value a user once
influenced is still untrusted when you re-read it from your own database (Module 03's point about inner
trust boundaries).

### Why string concatenation is the root cause

Here is the lab's login query, built by concatenation:

```java
String sql = "SELECT username, role FROM users "
           + "WHERE username = '" + username + "' AND password = '" + password + "'";
```

With honest input (`username = "alice"`) the database receives:

```sql
SELECT username, role FROM users WHERE username = 'alice' AND password = '...'
```

Now send `username = ' OR '1'='1' --`. The concatenation produces:

```sql
SELECT username, role FROM users WHERE username = '' OR '1'='1' --' AND password = '...'
```

Read it as the database does: the first `'` **closes** the username string; `OR '1'='1'` is a new, always-true
condition; `--` starts a **comment** that deletes the rest of the line, including the password check. The
`WHERE` is now always true, so the query returns the first user and the attacker is "authenticated". The
input stopped being a value and **became SQL**. No amount of escaping-by-hand or quote-stripping reliably
fixes this — the correct fix removes the concatenation entirely.

### The fix: parameterized queries / `PreparedStatement`

A **parameterized query** sends the SQL template and the values on **separate channels**. The database parses
the template with `?` as a placeholder *before* it ever sees your value, so the value cannot alter the
already-parsed structure:

```java
String sql = "SELECT username, role FROM users WHERE username = ? AND password = ?";
try (PreparedStatement ps = conn.prepareStatement(sql)) {
    ps.setString(1, username);   // bound as a VALUE, never parsed as SQL
    ps.setString(2, password);
    try (ResultSet rs = ps.executeQuery()) {
        return rs.next() ? Optional.of(rs.getString("role")) : Optional.empty();
    }
}
```

Now the payload `' OR '1'='1' --` is just a 15-character **username string** that happens to contain quotes
and dashes. The query looks for a user literally named `' OR '1'='1' --`, finds none, and returns nothing.
The quotes are stored and compared as ordinary characters; they are never structural. This is why
parameterization is the authoritative fix: it does not try to *detect* bad input, it removes the mechanism
by which input could ever be code.

Two things to internalize:

- **Bind every value, every time** — `WHERE`, `INSERT ... VALUES`, `UPDATE ... SET`, `LIMIT`, everywhere a
  value appears. One concatenated value is enough to be vulnerable. Consistency is the control.
- **`LIKE` patterns are values too.** Bind the *whole* pattern, wildcards included:
  `ps.setString(1, "%" + term + "%")`. Do not concatenate `term` into the SQL and leave only `%` in the
  string. (Note: `%` and `_` inside `term` are LIKE wildcards; that is a functionality nuance, not injection,
  and is handled with an `ESCAPE` clause if exact matching matters.)

### Dynamic identifiers cannot be parameterized: allowlist them

A bind parameter can stand in for a **value** (a string, number, date) but **never** for an **identifier** —
a table name, a column name, or a keyword like `ASC`/`DESC`. You cannot write `ORDER BY ?` and bind
`"price"`; the driver would send the literal string `'price'`, not the column. So when the *structure* must
be dynamic — "let the user sort by name or price" — parameters do not apply, and you are back to building
SQL text. Secure that with an **allowlist** (Module 03): map the caller's choice to a known-good constant and
reject or default anything else.

```java
private static final Map<String, String> ALLOWED_SORT = Map.of(
        "name", "name", "price", "price_cents");          // trusted constants only
String column = ALLOWED_SORT.getOrDefault(userChoice, "name");   // unknown -> safe default
String sql = "SELECT id, name, price_cents FROM products ORDER BY " + column;
```

The user's string is used only as a **map key**; the value concatenated into the SQL is always one of your
own hard-coded column names. This is the one place concatenation is acceptable — because the concatenated
text is a trusted constant, not user input.

### ORMs and JPA: binding by default, and the pitfalls

Most enterprise Java does not write raw JDBC; it uses an **ORM** (Object-Relational Mapper) such as
**Hibernate**, usually through the **JPA** (Jakarta Persistence API) standard. The good news: JPA/Hibernate
**parameterize automatically**. `em.find(User.class, id)`, repository methods, and the Criteria API all bind
their inputs — you get safety by default. The bad news: it is easy to opt *out* of that safety, in exactly
two ways:

- **JPQL/HQL concatenation.** JPQL is JPA's object query language. Written with a bound parameter it is safe;
  written with string concatenation it is injectable just like raw SQL:

  ```java
  // VULNERABLE — concatenated into JPQL:
  em.createQuery("SELECT u FROM User u WHERE u.name = '" + name + "'");
  // SAFE — named parameter, bound:
  em.createQuery("SELECT u FROM User u WHERE u.name = :name").setParameter("name", name);
  ```

- **Native-query concatenation.** When developers drop to a `createNativeQuery(...)` to use database-specific
  SQL, they are back to raw SQL and must use parameters there too. Native queries are the most common place
  ORM users reintroduce SQLi.

So the ORM does not make SQLi impossible; it makes the safe path the default and the unsafe path a deliberate
act of concatenation. The rule is unchanged: **bind parameters; never concatenate input.**

### Stored procedures: safe only if they, too, parameterize

A **stored procedure** is SQL logic stored and run inside the database, called from Java with a
`CallableStatement` (`{call find_user(?)}`). Calling one with **bound parameters** is safe and equivalent to
a parameterized query. But a stored procedure is **not automatically safe** — if its *internal* body builds
SQL by concatenating its arguments and runs it with dynamic SQL (`EXECUTE`/`EXEC`/`EXECUTE IMMEDIATE`), the
injection simply moves inside the database. Safety comes from parameterization wherever the query is finally
assembled, not from the ceremony of using a procedure.

### Least-privilege database accounts

Parameterization prevents the injection; **least privilege** limits the blast radius if one ever slips
through (a new native query, a missed code path). The application should connect as a role that can do
**only** what it needs:

- Grant the app role exactly the rights it uses — typically `SELECT`/`INSERT`/`UPDATE`/`DELETE` on specific
  tables — and **not** `DROP`, schema changes, or access to tables it never touches.
- Never run the app as the database **superuser/owner**. The lab connects as `app_user`, which has `SELECT`
  only; even a successful injection cannot `DROP TABLE` or write rows as that role, and revoking its access
  to the `secret_notes` table (Exercise 4) stops a UNION from reading it at all.
- Use **separate accounts** for migrations/admin vs the running app, and consider read-only replicas for
  read-only workloads.

This is Module 01's **least privilege** applied to the data tier: it does not fix the bug, it contains it.

## Technique walkthroughs

Each walkthrough is **vulnerable code → why it is risky → the secure fix**, matching a DAO in the lab app.
Start the Docker database, build and run the demo to watch it misbehave, then apply the fix and prove it with
`mvn test`.

### Walkthrough 1 — Authentication bypass: concatenated login → bound parameters (CWE-89)

**Vulnerable code.** `UserDao.authenticate` concatenates the credentials into the SQL:

```java
String sql = "SELECT username, role FROM users "
           + "WHERE username = '" + username + "' AND password = '" + password + "'";
try (Statement st = conn.createStatement();
     ResultSet rs = st.executeQuery(sql)) {
    return rs.next() ? Optional.of(rs.getString("role")) : Optional.empty();
}
```

**Why it is risky.** `username` crosses the trust boundary and is pasted into the query text. The payload
`username = ' OR '1'='1' --` (any password) rewrites the `WHERE` into an always-true condition and comments
out the password check, so the query returns the first user — an **authentication bypass**, the highest-impact
SQLi there is. This is **CWE-89**.

**Secure fix.** Use a `PreparedStatement` and bind both values:

```java
String sql = "SELECT username, role FROM users WHERE username = ? AND password = ?";
try (PreparedStatement ps = conn.prepareStatement(sql)) {
    ps.setString(1, username);
    ps.setString(2, password);
    try (ResultSet rs = ps.executeQuery()) {
        return rs.next() ? Optional.of(rs.getString("role")) : Optional.empty();
    }
}
```

The payload is now a literal username that does not exist, so no row matches and the bypass fails — while
`alice`/`alice-pw` still logs in. (Password *storage* — hashing with bcrypt/argon2 — is a separate concern,
out of scope here; the lab stores plaintext only to keep the injection demo focused.)

### Walkthrough 2 — UNION data exfiltration: concatenated `LIKE` → bound pattern (CWE-89)

**Vulnerable code.** `ProductDao.searchByName` concatenates the term into a `LIKE` pattern:

```java
String sql = "SELECT id, name, price_cents FROM products "
           + "WHERE name LIKE '%" + term + "%' ORDER BY name";
```

**Why it is risky.** The term `' UNION SELECT id, body, 0 FROM secret_notes --` closes the `LIKE` string and
appends a `UNION SELECT` that reads from an **unrelated table**, pulling the `LAB-MARKER-7F3A2B9E` canary
into the product results — **data exfiltration** across tables. A legitimate term with an apostrophe
(`O'Brien`) *also* breaks this query, which is the same root cause showing up as a plain bug: code and data
are confused.

**Secure fix.** Bind the whole pattern as one parameter:

```java
String sql = "SELECT id, name, price_cents FROM products WHERE name LIKE ? ORDER BY name";
try (PreparedStatement ps = conn.prepareStatement(sql)) {
    ps.setString(1, "%" + term + "%");   // wildcards + term, all sent as data
    try (ResultSet rs = ps.executeQuery()) { /* ... */ }
}
```

Now the UNION payload is searched for literally (no products match, the marker never appears) and `O'Brien`
works correctly. Parameterization fixed both the vulnerability and the quoting bug at once.

### Walkthrough 3 — Dynamic sort column: concatenated identifier → allowlist (CWE-89)

**Vulnerable code.** `ProductDao.searchSorted` concatenates a caller-supplied sort column:

```java
String sql = "... WHERE name LIKE '%" + term + "%' ORDER BY " + sortColumn;
```

**Why it is risky.** `sortColumn` is an **identifier**, so it cannot be bound as a parameter — but
concatenating it raw lets a caller inject SQL through the `ORDER BY` clause (error-based extraction, stacked
statements, or at minimum a crash). You cannot "parameterize your way out" here.

**Secure fix.** Allowlist the identifier — map the caller's label to a trusted constant, default anything
unknown:

```java
private static final Map<String, String> ALLOWED_SORT = Map.of(
        "name", "name", "price", "price_cents", "price_cents", "price_cents");
String column = ALLOWED_SORT.getOrDefault(sortColumn, "name");   // unknown -> safe default
String sql = "SELECT id, name, price_cents FROM products WHERE name LIKE ? ORDER BY " + column;
```

Only one of your own hard-coded column names is ever concatenated; the user's string is just a lookup key.
Combine with the bound `LIKE` parameter from Walkthrough 2 so the *value* is still parameterized.

## Tools reference

The lab uses a minimal, fully pinned toolchain so the build and database are reproducible on any machine.

| Tool | Version (pinned) | What it is / key use | One-line example |
|------|------------------|----------------------|------------------|
| **Temurin JDK** | 21 (LTS) | Eclipse Adoptium build of the JDK; compiles and runs the app | `java -version` |
| **Apache Maven** | 3.9.x | Build and dependency tool | `mvn clean test` |
| **Docker + Compose** | current | Runs the local PostgreSQL database | `docker compose up -d` |
| **PostgreSQL** | `postgres:16.4-alpine` | The local database (image tag pinned) | `docker compose ps` |
| **PostgreSQL JDBC driver** | 42.7.4 | Lets Java reach PostgreSQL over JDBC | `DriverManager.getConnection(url, ...)` |
| **JUnit 5 (Jupiter)** | 5.10.2 | Test framework; the security tests you must make pass | `mvn test` |
| **SpotBugs + FindSecBugs** | 4.8.5.0 / 1.13.0 | **SAST**: flags `SQL_INJECTION_JDBC` | `mvn spotbugs:check` |

Key JDBC methods: `Connection.prepareStatement(sql)` (make a template), `PreparedStatement.setString/setInt`
(bind a value to a `?`), `PreparedStatement.executeQuery()` (run and get a `ResultSet`),
`Connection.prepareCall("{call p(?)}")` (call a stored procedure safely). Avoid building the SQL string that
goes into `Statement.executeQuery(String)` from any untrusted value.

## Common pitfalls

- **Escaping quotes by hand instead of parameterizing.** Doubling `'` or stripping characters is a denylist
  (Module 03) — it misses encodings, numeric contexts (no quotes to escape), and `--`/`/* */` comment
  tricks. Use bound parameters; let the driver handle representation.
- **"Validation will stop SQLi."** Input validation (Module 03) reduces the surface and is good defense in
  depth, but a legitimate value like `O'Brien` contains a quote. Validation is **not** the fix;
  parameterization is.
- **Parameterizing most queries, concatenating "just this one."** A single concatenated value is a
  vulnerability. The reporting query, the admin search, the quick hotfix — those are where SQLi lives. Bind
  everywhere.
- **Trying to bind an identifier.** `ORDER BY ?`, `FROM ?`, `SELECT ?` do not work for table/column names.
  Allowlist identifiers instead.
- **Concatenating into a `LIKE` and only binding half.** Build the full pattern (`"%" + term + "%"`) and bind
  *that*; do not splice `term` into the SQL.
- **Assuming an ORM is automatically safe.** JPQL/HQL and native queries built by string concatenation are
  just as injectable. Use named/positional parameters there too.
- **Assuming a stored procedure is automatically safe.** If its body builds and `EXECUTE`s dynamic SQL from
  its arguments, the injection moved inside the database.
- **Second-order injection.** Data read back from your own database is still untrusted if a user ever
  influenced it — parameterize when you re-use it.
- **Running the app as the DB superuser.** It turns a read-only bug into a drop-the-schema incident. Use a
  least-privilege role.
- **Leaking the DB error to the user.** A raw SQL error aids an attacker and leaks schema (Module 02,
  CWE-209). Return a generic message; log the detail server-side.

## Detection and mitigation

Because this is a defensive course, detection and mitigation is the product. The weakness is **CWE-89, SQL
Injection** (OWASP Top 10 A03: Injection). Layer the defenses, cheapest and most authoritative first.

**1. Parameterize every query (the fix — design + code).** Use `PreparedStatement` with bound parameters, or
your ORM's named/positional parameters, for **every** value in **every** query — `SELECT`, `INSERT`,
`UPDATE`, `DELETE`, `LIKE`, `LIMIT`, native queries, and the bodies of stored procedures. Never build SQL by
concatenating untrusted input. For the rare **dynamic identifier** (sort column, table name), use an
**allowlist** of known-good constants. Make this a visible, consistent rule: one shared DAO/repository layer,
reviewed once, used everywhere — scattered ad-hoc queries are where the missed concatenation hides. This
single practice eliminates the vulnerability; everything below contains or detects it.

**2. Least-privilege database accounts (defense in depth).** Connect as a role with only the rights the app
uses — specific tables, no `DROP`/DDL, never the superuser — and split admin/migration accounts from the
runtime account. If an injection ever slips through, least privilege caps what it can read or destroy
(the lab proves this by revoking the app role's access to the marker table).

**3. Input validation (defense in depth, not the fix).** Validate type, length, format, and range at the
boundary (Module 03). An allowlisted integer ID cannot carry a payload and a length-capped field cannot carry
a long UNION — but a valid `O'Brien` still contains a quote, so validation shrinks the surface without ever
being the authoritative control.

**4. SAST / linters (automated, in the build and IDE).** **SpotBugs** with the **FindSecBugs** plugin scans
compiled bytecode and flags `SQL_INJECTION_JDBC` (and ORM-specific patterns) when a tainted string reaches a
statement without parameterization. Wire `mvn spotbugs:check` into CI so a new finding **fails the build**.
SAST catches the mechanical pattern cheaply; it cannot prove an allowlist is correct or catch a value
laundered through enough helpers — hence human review as well.

**5. WAF as an outer layer (defense in depth, never the fix).** A **Web Application Firewall** can match and
block common SQLi signatures in HTTP requests, buying time against automated scanning and known payloads. But
a WAF is signature-based and bypassable (encodings, novel payloads, non-HTTP paths), so it is an outer net,
**not** a substitute for parameterized code. Treat a WAF alert as a signal to find the unparameterized query,
not as the remediation.

**6. Code review + fail-secure errors (human).** A reviewer asks of every query: *is every value bound? is
any identifier allowlisted? does a DB error return a generic message (Module 02) rather than leaking SQL or
schema?* Review is the only layer that catches a logically-correct-looking but concatenated query a linter
missed. Parameterize + least privilege + validation + SAST + WAF + review, layered, is the mitigation — each
covers the others' blind spots.

## Key takeaways

- **SQL injection (CWE-89)** happens when untrusted input is concatenated into SQL so it can change the
  query's **structure**, not just its data — enabling auth bypass, data theft, and data loss.
- The root cause is **confusing code and data** via **string concatenation**. A single `'` in the input can
  turn a value into SQL.
- The authoritative fix is the **parameterized query**: JDBC `PreparedStatement` with **bound parameters**
  (`?` + `setString`/`setInt`). The value can never be parsed as SQL. Bind **every** value, **every** query.
- **`LIKE` patterns are values** — bind `"%" + term + "%"` as one parameter.
- A **dynamic identifier** (table/column/sort) **cannot** be bound. Secure it with an **allowlist** of
  trusted constants.
- **ORMs/JPA** bind by default but are re-opened to injection by **JPQL/HQL** and **native-query**
  concatenation. **Stored procedures** are safe only if they do not build dynamic SQL from their arguments.
- **Least-privilege DB accounts** do not fix the bug; they **contain** it. Never run the app as the DB
  superuser.
- **Input validation** (Module 03) is **defense in depth**, not the fix; a legitimate value can contain a
  quote.
- Mitigation is layered: **parameterize everywhere** + **least privilege** + **validation** + **SAST
  (SpotBugs/FindSecBugs)** + **WAF (outer net)** + **code review** — with parameterization the one that
  actually removes the vulnerability.

## Further reading

Public references only.

- **OWASP** — [SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html);
  [Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html);
  [SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection);
  the [OWASP Top 10](https://owasp.org/www-project-top-ten/) (A03 Injection).
- **CWE** — [CWE-89 SQL Injection](https://cwe.mitre.org/data/definitions/89.html),
  [CWE-564 SQL Injection: Hibernate](https://cwe.mitre.org/data/definitions/564.html),
  [CWE-943 Improper Neutralization in a Data Query Logic](https://cwe.mitre.org/data/definitions/943.html).
- **CERT** — [SEI CERT Oracle Coding Standard for Java](https://wiki.sei.cmu.edu/confluence/display/java),
  rule **IDS00-J** (prevent SQL injection).
- **Oracle / Jakarta** — [JDBC `PreparedStatement` tutorial](https://docs.oracle.com/javase/tutorial/jdbc/basics/prepared.html);
  [Jakarta Persistence (JPA) specification](https://jakarta.ee/specifications/persistence/).
- **PostgreSQL** — [PostgreSQL JDBC driver documentation](https://jdbc.postgresql.org/documentation/),
  [GRANT / roles and privileges](https://www.postgresql.org/docs/16/sql-grant.html).
- **Tools** — [SpotBugs](https://spotbugs.github.io/) and
  [Find Security Bugs](https://find-sec-bugs.github.io/).

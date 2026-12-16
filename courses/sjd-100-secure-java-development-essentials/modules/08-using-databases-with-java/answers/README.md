# Answers: Using Databases with Java

Course: SJD-100, Module 08

Worked solutions for [`../lab/`](../lab/). Try each exercise before reading.
Fixed source is in [`solution/com/example/jdbcsec/`](solution/com/example/jdbcsec/)
(`UserDao.java`, `ProductDao.java`) — copy a file over the matching one in
`../lab/sqli-dao-app/src/main/java/com/example/jdbcsec/`, or apply the same edit
by hand. All edits are in `src/main`; the tests are the specification and stay
untouched. Start the database first (`docker compose up -d`) and run `mvn test`
after each exercise.

---

## Exercise 1 — Authentication bypass (CWE-89)

**Diagnosis.** `UserDao.authenticate` concatenates the credentials into the SQL:

```java
String sql = "SELECT username, role FROM users "
           + "WHERE username = '" + username + "' AND password = '" + password + "'";
```

Send `username = ' OR '1'='1' --` and the database receives:

```sql
SELECT username, role FROM users WHERE username = '' OR '1'='1' --' AND password = '...'
```

The first `'` closes the username string, `OR '1'='1'` is always true, and `--`
comments out the password check. The query returns the first user (`alice`), so
`authenticate` returns a role although no valid password was supplied — an
authentication bypass. (You can see it in `mvn -q compile exec:java`: the bypass
line prints `role = Optional[user]`.)

**Fix.** Parameterize — send the SQL template and the values separately:

```java
public Optional<String> authenticate(String username, String password) throws SQLException {
    String sql = "SELECT username, role FROM users WHERE username = ? AND password = ?";
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
        ps.setString(1, username);
        ps.setString(2, password);
        try (ResultSet rs = ps.executeQuery()) {
            return rs.next() ? Optional.of(rs.getString("role")) : Optional.empty();
        }
    }
}
```

**Reasoning.** The `?` placeholders are bind variables. The driver parses the
template with the holes *before* it sees your values, so the payload can only be
a *value*. The database now looks for a user literally named `' OR '1'='1' --`,
finds none, and returns empty. `alice`/`alice-pw` still matches, so the
legitimate tests stay green.

**Dead ends worth knowing.**
- *Escaping the quote by hand* (doubling `'` or stripping it) is a denylist: it
  misses numeric contexts, comment tricks, and encodings, and it mangles real
  data. Don't.
- *Validating the username* (Module 03) is good defense in depth but not the fix
  here — a real username/name can contain a quote. Parameterize.

**Verify.** `UserDaoTest.authBypassIsBlocked` passes;
`legitimateLoginSucceeds` and `wrongPasswordFails` stay green.

---

## Exercise 2 — UNION data-leak search (CWE-89)

**Diagnosis.** `ProductDao.searchByName` concatenates the term into the `LIKE`
pattern:

```java
String sql = "... WHERE name LIKE '%" + term + "%' ORDER BY name";
```

The term `' UNION SELECT id, body, 0 FROM secret_notes --` produces:

```sql
... WHERE name LIKE '%' UNION SELECT id, body, 0 FROM secret_notes --%' ORDER BY name
```

`LIKE '%'` matches every product, then `UNION SELECT ... FROM secret_notes`
appends the marker row (`LAB-MARKER-7F3A2B9E`) into the result set — data pulled
from a table the search has no business reading. The column count and types line
up (`id, body, 0` ↔ `id, name, price_cents`), which is exactly what a real
attacker probes for. The legitimate term `O'Brien` breaks the same query with a
syntax error — same root cause, showing up as a plain bug.

**Fix.** Bind the whole LIKE pattern as one parameter:

```java
public List<Product> searchByName(String term) throws SQLException {
    String sql = "SELECT id, name, price_cents FROM products WHERE name LIKE ? ORDER BY name";
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
        ps.setString(1, "%" + term + "%");   // wildcards + term, all sent as data
        try (ResultSet rs = ps.executeQuery()) {
            List<Product> out = new ArrayList<>();
            while (rs.next()) {
                out.add(new Product(rs.getInt("id"), rs.getString("name"), rs.getInt("price_cents")));
            }
            return out;
        }
    }
}
```

**Reasoning.** Build the full pattern (`"%" + term + "%"`) in Java and bind
*that*. The UNION payload is now searched for literally — no product is named
`' UNION SELECT ...`, so nothing matches and the marker never returns. `O'Brien`
is matched as data, so the apostrophe test passes too. One change fixed both the
vulnerability and the quoting bug.

**Dead end.** Binding only part of it — concatenating `term` into the SQL and
leaving `%` in the string — is still injectable. Bind the whole value.

**Verify.** `ProductDaoTest.unionInjectionCannotExtractMarker` and
`searchWithApostropheWorks` pass; `legitimateSearchWorks` stays green.

---

## Exercise 3 — Allowlist the dynamic sort column (CWE-89)

**Diagnosis.** `ProductDao.searchSorted` concatenates a caller-supplied column
into `ORDER BY`:

```java
String sql = "... WHERE name LIKE '%" + term + "%' ORDER BY " + sortColumn;
```

`sortColumn` is a SQL **identifier**, not a value, so `ORDER BY ?` cannot bind it
— a bound parameter would send the literal string `'price_cents'`, not the
column. Concatenating it raw lets a caller inject through the clause (crash,
error-based extraction, or stacked statements). You cannot parameterize an
identifier.

**Fix.** Keep the LIKE value bound, and resolve the identifier through an
**allowlist** of trusted constants:

```java
private static final Map<String, String> ALLOWED_SORT = Map.of(
        "name", "name", "price", "price_cents", "price_cents", "price_cents");
private static final String DEFAULT_SORT = "name";

public List<Product> searchSorted(String term, String sortColumn) throws SQLException {
    String column = ALLOWED_SORT.getOrDefault(sortColumn, DEFAULT_SORT);  // unknown -> default
    String sql = "SELECT id, name, price_cents FROM products WHERE name LIKE ? ORDER BY " + column;
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
        ps.setString(1, "%" + term + "%");
        try (ResultSet rs = ps.executeQuery()) { /* ... read rows ... */ }
    }
}
```

**Reasoning.** The caller's string is used only as a **map key**. The value
concatenated into the SQL is always one of your own hard-coded column names, so
`price_cents; DROP TABLE products --` matches nothing in the map and becomes the
safe default (`name`) — no SQL fragment ever reaches the query. This is the one
place concatenation is acceptable, because the concatenated text is a trusted
constant, not user input.

**Verify.** `ProductDaoTest.sortColumnIsAllowlisted` passes: `price_cents` sorts
ascending (the 500-cent `O'Brien Special` first) and the malicious column falls
back to the default and still returns rows.

---

## Exercise 4 — Least privilege (defense in depth)

The app connects as `app_user`, created in `db/init.sql` with `SELECT` only — no
`INSERT`/`UPDATE`/`DELETE`, no DDL, not the superuser. Revoke the marker table
from it:

```
docker compose exec db psql -U postgres -d labdb \
  -c "REVOKE SELECT ON secret_notes FROM app_user;"
```

Now temporarily restore the *vulnerable* `searchByName` and run the UNION
payload: instead of leaking the marker, the query fails with
`ERROR: permission denied for table secret_notes`. Least privilege stopped the
leak as a **second layer**, even with the code bug present. That is the point —
it does not fix the injection (a UNION against a table the role *can* read would
still work), it **contains** the blast radius.

```
grep -n "DROP\|INSERT\|UPDATE\|DELETE" db/init.sql   # app_user is granted none of these
```

**Reset.** `docker compose down -v && docker compose up -d` re-seeds from scratch,
or `GRANT SELECT ON secret_notes TO app_user;` to restore just this grant. Make
sure the real fix (parameterized `searchByName`) is back in place.

**Verify.** You can show that `app_user` holds only `SELECT` on the tables it
uses, and that revoking `secret_notes` blocks the UNION leak independently of the
code fix.

---

## Exercise 5 — Catch it with SAST (detection)

On the vulnerable code:

```
mvn spotbugs:check     # build FAILS; FindSecBugs reports SQL_INJECTION_JDBC
mvn spotbugs:gui       # inspect the finding
```

FindSecBugs flags the tainted query string reaching `Statement.executeQuery` in
`UserDao.authenticate` and `ProductDao.searchByName`/`searchSorted`. After the
parameterized fixes, the string passed to the database is a constant template, so
`mvn spotbugs:check` reports clean and the build passes.

**Caveat.** SAST has false negatives — a value laundered through enough helper
methods, or built in a way the taint analysis loses track of, can slip past. Keep
the JUnit tests and code review as well; wire `mvn spotbugs:check` into CI so a
regression fails the pipeline.

---

## Self-check quiz

1. In one sentence, what makes SQL injection possible?
2. What is the difference between a JDBC `Statement` and a `PreparedStatement`,
   and why does it matter for security?
3. Walk through how `' OR '1'='1' --` bypasses the login query.
4. Why does binding the username as a parameter stop the bypass, when escaping
   quotes by hand does not?
5. When you parameterize a `LIKE` search, what exactly do you bind — and what is
   the mistake to avoid?
6. Why can't you fix the `ORDER BY` injection with a bound parameter, and what do
   you use instead?
7. ORMs like Hibernate parameterize by default. Name the two common ways
   developers reintroduce SQL injection anyway.
8. Is a stored procedure automatically safe from SQL injection? Explain.
9. The app connects as a `SELECT`-only role. Does that fix SQL injection? What
   does it do?
10. Why is a WAF not a substitute for parameterized queries?

### Answers

1. Untrusted input is concatenated into a SQL string so it can change the
   **structure** of the query (not just supply data) — code and data are
   confused (CWE-89).
2. A `Statement` sends the whole SQL as one string, so the database parses input
   as SQL; a `PreparedStatement` sends a template with `?` placeholders and the
   values separately, so a bound value is parsed only as data and can never alter
   the query structure.
3. The leading `'` closes the username literal, `OR '1'='1'` adds an always-true
   condition, and `--` comments out the password check, so the WHERE is always
   true and the first user's row is returned without a valid password.
4. A bound parameter is never re-parsed as SQL, so the quotes are just characters
   in a value; hand-escaping is a denylist that misses encodings, comments, and
   numeric contexts and mangles legitimate data.
5. Bind the **whole** pattern, `"%" + term + "%"`, as one parameter. The mistake
   is concatenating `term` into the SQL and leaving only the `%` in the string —
   still injectable.
6. A bind parameter can only be a **value**, not an **identifier** (column/table
   name); `ORDER BY ?` would send the literal string, not the column. Use an
   **allowlist** that maps the caller's choice to a trusted constant column name.
7. **JPQL/HQL** built by string concatenation, and **native queries**
   (`createNativeQuery`) built by concatenation — both bypass the ORM's default
   binding.
8. No. Calling it with bound parameters is safe, but if the procedure's body
   builds and `EXECUTE`s dynamic SQL from its arguments, the injection just moves
   inside the database.
9. No — it does **not** fix the injection; it **contains** it (least privilege /
   defense in depth). A successful injection as that role cannot `DROP`, write,
   or read tables it was not granted, limiting the damage.
10. A WAF matches signatures in HTTP traffic and is bypassable (encodings, novel
    payloads, non-HTTP paths); it is an outer net that buys time, while
    parameterization removes the vulnerability in the code itself.

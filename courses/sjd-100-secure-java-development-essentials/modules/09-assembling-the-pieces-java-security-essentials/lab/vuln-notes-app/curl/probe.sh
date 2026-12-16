#!/usr/bin/env bash
# SJD-100 Module 09 capstone - manual probes for the flaw categories that a
# plain-HTTP JUnit client cannot assert reliably (cookie Secure/SameSite flags,
# wildcard CORS, session fixation, weak logout, credential-in-logs).
#
# Benign, local only: every request goes to YOUR app on 127.0.0.1.
# Run the app first (mvn spring-boot:run) with the Docker DB up.
#
# Usage:  ./curl/probe.sh            (defaults to http://localhost:8080)
#         BASE=http://localhost:8080 ./curl/probe.sh
set -u
BASE="${BASE:-http://localhost:8080}"
JAR="$(mktemp)"            # cookie jar

echo "== F5 (Module 05) cookie flags on the session cookie =="
# Look for HttpOnly / Secure / SameSite in the Set-Cookie header.
curl -s -D - -o /dev/null "$BASE/notes" | grep -i '^set-cookie' || echo "(no Set-Cookie)"
echo "  want after fix: HttpOnly; Secure; SameSite=Strict (or Lax)"
echo

echo "== F6 (Module 06) actuator env leak =="
curl -s -o /dev/null -w "  /actuator/env -> HTTP %{http_code}\n" "$BASE/actuator/env"
echo "  want after fix: 404 (only /actuator/health exposed)"
echo

echo "== F6 (Module 06) wildcard CORS =="
curl -s -D - -o /dev/null -H "Origin: https://evil.example" "$BASE/notes" \
  | grep -i '^access-control-allow-' || echo "  (no CORS headers - good)"
echo "  want after fix: no Access-Control-Allow-* for an untrusted origin"
echo

echo "== F7 (Module 07) session fixation: id must change on login =="
PRE=$(curl -s -c "$JAR" -D - -o /dev/null "$BASE/notes" | grep -i '^set-cookie' | sed -n 's/.*JSESSIONID=\([^;]*\).*/\1/p')
curl -s -b "$JAR" -c "$JAR" -o /dev/null \
     --data-urlencode "username=alice" --data-urlencode "password=alice-password" "$BASE/login"
POST=$(grep -i JSESSIONID "$JAR" | awk '{print $NF}' | tail -n1)
echo "  pre-login id : ${PRE:-<none>}"
echo "  post-login id: ${POST:-<none>}"
echo "  want after fix: the two ids DIFFER (session id rotated on login)"
echo

echo "== F7 (Module 07) weak logout: session must die on logout =="
curl -s -b "$JAR" -o /dev/null -X POST "$BASE/logout"
# After a real logout the old session id is invalid; re-using it should not be
# treated as an authenticated session. (Inspect manually - see answers/README.)
echo "  after fix: the cookie above is invalidated; reusing it starts a NEW session"
echo

echo "== F2 (Module 02) credential logging =="
echo "  grep the running app's console/log output for a cleartext password:"
echo "    grep -i 'password=' <app-log>     # vulnerable logs 'password=alice-password'"
echo

echo "== F2 (Module 02) verbose error =="
curl -s --data-urlencode "username=x'" --data-urlencode "password=y" "$BASE/login"
echo
echo "  want after fix: a generic message, NOT a PostgreSQL 'ERROR: ...' string"

rm -f "$JAR"

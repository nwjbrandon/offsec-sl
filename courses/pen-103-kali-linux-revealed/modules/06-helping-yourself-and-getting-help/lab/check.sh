#!/usr/bin/env bash
# PEN-103 Module 06 — structural checker.
#
# This does NOT grade your answers (that would spoil the exercises). It only
# confirms you have RECORDED a finding for each exercise and that your
# Exercise-7 help request contains the parts a good question needs. Compare
# your actual findings against answers/README.md after you finish.
set -u

LABHOME=/root/m06
FIND="$LABHOME/findings.txt"
HELP="$LABHOME/help-request.md"
pass=0; fail=0
ok()  { echo "  [PASS] $*"; pass=$((pass+1)); }
no()  { echo "  [FAIL] $*"; fail=$((fail+1)); }

echo "== findings.txt =="
if [ -f "$FIND" ]; then
  ok "findings.txt exists"
  for n in 2 3 4 5 6; do
    if grep -qiE "^\s*(ex(ercise)?\s*)?$n[:).]" "$FIND"; then
      ok "has an entry labelled for Exercise $n"
    else
      no "no entry labelled for Exercise $n (start a line with '$n:' )"
    fi
  done
else
  no "create $FIND and record one line per exercise, e.g. '2: the flag is ...'"
fi

echo "== help-request.md (Exercise 7) =="
if [ -f "$HELP" ]; then
  ok "help-request.md exists"
  check_kw() { if grep -qiE "$1" "$HELP"; then ok "$2"; else no "$2"; fi; }
  check_kw "goal|trying to"                 "states the GOAL (what you are trying to do)"
  check_kw "kali|uname|rolling|version"     "states the ENVIRONMENT (Kali version / uname)"
  check_kw "command|\\\$ |# "               "includes the EXACT COMMAND run"
  check_kw "error|fatal|failed|output"      "includes the EXACT OUTPUT / error text"
  check_kw "tried|already|checked"          "says what you ALREADY TRIED"
  check_kw "reproduc|steps|step 1|1\\."     "gives a MINIMAL REPRODUCTION"
else
  no "create $HELP — a well-formed help request (see content.md 'How to ask a question')"
fi

echo
echo "Result: $pass passed, $fail failed."
[ "$fail" -eq 0 ] && echo "Structure looks complete. Now check your answers against answers/README.md."

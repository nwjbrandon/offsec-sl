#!/usr/bin/env python3
"""
SEC-100 Module 19 - lab progress checker.

This does NOT solve anything for you. It asks the local Juice Shop instance
which of its built-in challenges you have solved, and prints a scoreboard for
the exercises in this lab. Solve an exercise in the app, then run this to
confirm the server agrees you did it.

Usage:
    python3 -I check.py                      # checks http://127.0.0.1:3000
    python3 -I check.py http://127.0.0.1:3000

It only talks to your own local lab on 127.0.0.1. Nothing leaves your machine.
"""
import json
import sys
import urllib.request
import urllib.error

DEFAULT_URL = "http://127.0.0.1:3000"

# Exercise label -> substring to match against a Juice Shop challenge name.
# Matching is case-insensitive and uses the challenge's "name" field.
TARGETS = [
    ("Ex 2  Reflected/DOM XSS (alert fires)", "dom xss"),
    ("Ex 3  SQLi login bypass (log in as admin)", "login admin"),
    ("Ex 4  IDOR (view another user's basket)", "view basket"),
    ("Ex 5  Broken access control (find the Score Board)", "score board"),
    ("Ex 6  Security misconfiguration (provoke an error)", "error handling"),
]


def fetch_challenges(base):
    url = base.rstrip("/") + "/api/Challenges/"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        payload = json.load(resp)
    return payload.get("data", [])


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_URL
    try:
        challenges = fetch_challenges(base)
    except urllib.error.URLError as exc:
        print(f"[!] Could not reach Juice Shop at {base} ({exc}).")
        print("    Is the lab up?  docker compose up -d   (then wait ~30s)")
        return 2

    by_name = {c.get("name", "").lower(): c for c in challenges}

    print(f"Juice Shop scoreboard check against {base}")
    print("-" * 60)
    solved_count = 0
    for label, needle in TARGETS:
        match = next((c for n, c in by_name.items() if needle in n), None)
        if match is None:
            mark = "?"   # challenge not found in this image version
        elif match.get("solved"):
            mark = "SOLVED"
            solved_count += 1
        else:
            mark = "- not yet -"
        print(f"  [{mark:^11}] {label}")
    print("-" * 60)
    print(f"{solved_count}/{len(TARGETS)} tracked exercises confirmed solved.")
    print("Exercise 1 (observe/tamper) and Exercise 7 (write-up) are checked by")
    print("you, not by the server. See lab/README.md for their success criteria.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

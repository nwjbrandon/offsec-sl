"""
Security regression test - SCAFFOLD.

Copy this file to test_security.py and write at least one real assertion that
proves one of your fixes stops the attack it was meant to stop. The grader runs
`python3 -m unittest test_security` and needs at least one passing test.

Idea: a *security regression test* reproduces the attack and asserts it now
fails safely, so the fix can never silently regress in a future change. Good
candidates from this lab:
  - greet() must HTML-encode a <script> payload (CWE-79)
  - get_user()/search_notes() must treat a quote as data, not SQL (CWE-89)
  - load_session() must reject/ignore a pickle payload, not execute it (CWE-502)
  - calculate() must refuse a non-literal expression like "__import__('os')" (CWE-95)

You do NOT need a database for the greet() test - start there.
"""

import os
import sys
import unittest

# Make app/app_fixed.py importable regardless of where the test is run from.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "app"))

import app_fixed  # noqa: E402  (your secure version)


class SecurityRegressionTests(unittest.TestCase):
    def test_greet_encodes_html(self):
        # TODO: assert that a <script> payload comes back HTML-encoded, so the
        # browser renders it as text instead of executing it.
        self.fail("replace this with a real assertion")

    # TODO: add at least one more test for a different fix if you like.


if __name__ == "__main__":
    unittest.main()

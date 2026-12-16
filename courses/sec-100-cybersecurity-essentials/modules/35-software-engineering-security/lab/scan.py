#!/usr/bin/env python3
"""
scan.py - a tiny, dependency-free SAST + secret scanner for the SEC-100
Module 35 secure-code-review lab.

It is a stand-in for a real static-analysis tool (semgrep, bandit) so the lab
runs completely offline with zero installs. It parses a Python file's Abstract
Syntax Tree (AST) and applies a fixed set of rules, plus a couple of regex
checks for hardcoded secrets. Each rule maps to a CWE, exactly as a real SAST
tool reports.

Usage:
    python3 scan.py app/app.py            # scan one file, print findings
    python3 scan.py app/app_fixed.py      # should print 0 findings once fixed

Exit code is the number of findings (0 = clean), so it can gate a build.

Rules (what trips each, and the fix that makes it pass):
  R-SQL   CWE-89   .execute()/.executemany()/.executescript() whose query
                   argument is built by concatenation, %-format, .format() or
                   an f-string.  Fix: pass a constant query + a parameter tuple.
  R-CMD   CWE-78   any call with the keyword argument shell=True.
                   Fix: drop shell=True and pass an argument list.
  R-EVAL  CWE-95   a call to the builtins eval() or exec().
                   Fix: remove it; use ast.literal_eval or a safe parser.
  R-HASH  CWE-327  hashlib.md5(...) or hashlib.sha1(...).
                   Fix: use a password KDF (hashlib.pbkdf2_hmac) or sha256+.
  R-DESER CWE-502  pickle.loads()/pickle.load(), or yaml.load() with no Loader.
                   Fix: use a data-only format (json.loads) or yaml.safe_load.
  R-XSS   CWE-79   a return of a string that contains an HTML '<' built by
                   concatenation/f-string, with no escape()/quote() applied.
                   Fix: wrap untrusted parts in html.escape(...).
  R-SEC   CWE-798  assignment of a string literal to a secret-looking name
                   (API_KEY, SECRET, TOKEN, PASSWORD, ...).
                   Fix: read from os.environ / a secrets manager instead.
"""

import ast
import re
import sys

SECRET_NAME = re.compile(
    r"(API_?KEY|SECRET|TOKEN|PASS(WORD|WD)?|PRIVATE_?KEY|CREDENTIAL)", re.I
)


def _is_string_building(node):
    """True if the node builds a string from parts (concat, %, .format, f-str)."""
    if isinstance(node, ast.JoinedStr):  # f-string
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _contains_html(node):
    """True if any string constant in the subtree contains a '<' (HTML tag)."""
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and "<" in n.value:
            return True
    return False


def _contains_escape(node):
    """True if any call in the subtree is to an escape()/quote() function."""
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in ("escape", "quote", "quote_plus", "clean", "sanitize"):
                return True
    return False


class Scanner(ast.NodeVisitor):
    def __init__(self):
        self.findings = []

    def add(self, node, rule, cwe, msg):
        self.findings.append(
            {"line": getattr(node, "lineno", 0), "rule": rule, "cwe": cwe, "msg": msg}
        )

    def visit_Call(self, node):
        func = node.func

        # R-CMD: shell=True
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self.add(node, "R-CMD", "CWE-78", "subprocess call with shell=True")

        # R-EVAL: builtin eval()/exec()
        if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
            self.add(node, "R-EVAL", "CWE-95", f"use of {func.id}()")

        if isinstance(func, ast.Attribute):
            attr = func.attr
            base = func.value.id if isinstance(func.value, ast.Name) else ""

            # R-SQL: query built by string-building
            if attr in ("execute", "executemany", "executescript"):
                if node.args and _is_string_building(node.args[0]):
                    self.add(node, "R-SQL", "CWE-89", "SQL query built by string concatenation/format")

            # R-HASH: weak hash
            if base == "hashlib" and attr in ("md5", "sha1"):
                self.add(node, "R-HASH", "CWE-327", f"weak hash hashlib.{attr}()")

            # R-DESER: unsafe deserialization
            if base == "pickle" and attr in ("loads", "load"):
                self.add(node, "R-DESER", "CWE-502", f"unsafe pickle.{attr}()")
            if base == "yaml" and attr == "load":
                has_loader = any(kw.arg in ("Loader", "loader") for kw in node.keywords)
                if not has_loader:
                    self.add(node, "R-DESER", "CWE-502", "yaml.load() without a safe Loader")

        self.generic_visit(node)

    def visit_Return(self, node):
        # R-XSS: returning built-up HTML without escaping
        if node.value is not None and _is_string_building(node.value):
            if _contains_html(node.value) and not _contains_escape(node.value):
                self.add(node, "R-XSS", "CWE-79", "HTML built from unescaped data in a return")
        self.generic_visit(node)

    def visit_Assign(self, node):
        # R-SEC: hardcoded secret literal
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if len(node.value.value) >= 6:
                for tgt in node.targets:
                    name = tgt.id if isinstance(tgt, ast.Name) else ""
                    if name and SECRET_NAME.search(name):
                        self.add(node, "R-SEC", "CWE-798", f"hardcoded secret in {name}")
        self.generic_visit(node)


def scan_file(path):
    with open(path, "r") as fh:
        src = fh.read()
    tree = ast.parse(src, filename=path)
    s = Scanner()
    s.visit(tree)
    return sorted(s.findings, key=lambda f: (f["line"], f["rule"]))


def main(argv):
    if len(argv) != 2:
        print("usage: python3 scan.py <file.py>")
        return 2
    path = argv[1]
    findings = scan_file(path)
    if not findings:
        print(f"{path}: 0 findings - clean")
        return 0
    print(f"{path}: {len(findings)} finding(s)")
    for f in findings:
        print(f"  line {f['line']:>3}  {f['rule']:<7} {f['cwe']:<8} {f['msg']}")
    return len(findings)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

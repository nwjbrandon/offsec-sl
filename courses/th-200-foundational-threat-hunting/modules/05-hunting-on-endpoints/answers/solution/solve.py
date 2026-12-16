#!/usr/bin/env python3
"""solve.py - runs the Module 05 hunt end to end and prints the reconstructed
intrusion chain with ATT&CK mappings.

It is the answer key as a script: it calls the lab's own stack.py with the exact
commands documented in answers/README.md, so you can diff your hunt against the
expected output. It adds no detection logic of its own.

Usage:
  python3 -I solve.py

Standard library only (Python 3.8+).
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
STACK = os.path.normpath(os.path.join(HERE, "..", "..", "lab", "scripts", "stack.py"))

STEPS = [
    ("EX1  baseline: most common Windows parent>child (tall stacks = normal)",
     ["sysmon", "--field", "pair", "--where", "EventID=1", "--top", "4"]),
    ("EX1  baseline: most common Linux parent>child",
     ["auditd", "--field", "pair", "--top", "4"]),
    ("EX2  initial access: rare Windows parent>child (look for Office>shell)",
     ["sysmon", "--field", "pair", "--where", "EventID=1", "--bottom", "6"]),
    ("EX2  web shell: rare Linux parent>child (look for nginx>sh)",
     ["auditd", "--field", "pair", "--bottom", "14"]),
    ("EX3  LOLBins: rarest Windows process images",
     ["sysmon", "--field", "img", "--where", "EventID=1", "--bottom", "12"]),
    ("EX4  stager: command-line length outlier (encoded PowerShell)",
     ["sysmon", "--field", "cmd", "--where", "cmdlen>150"]),
    ("EX4  payload download via certutil",
     ["sysmon", "--field", "cmd", "--where", "cmd~urlcache"]),
    ("EX4  C2 destination (EID3) - rarest dest IP is the odd one out",
     ["sysmon", "--field", "DestinationIp", "--where", "EventID=3"]),
    ("EX5  persistence: scheduled task creation (vs benign /query)",
     ["sysmon", "--field", "cmd", "--where", "cmd~schtasks"]),
    ("EX5  persistence: Run-key set (EID13)",
     ["sysmon", "--field", "TargetObject", "--where", "EventID=13"]),
    ("EX5  credential access: who accessed LSASS (EID10)",
     ["sysmon", "--field", "SourceImage", "--where", "EventID=10"]),
    ("EX6  pivot: same C2 IP seen on Linux as www-data",
     ["auditd", "--field", "cmd", "--where", "user~www-data"]),
    ("EX6  lateral movement: processes parented by WmiPrvSE on the file server",
     ["sysmon", "--field", "pair", "--where", "pimg~WmiPrvSE"]),
    ("EX6  impact prep: shadow-copy deletion",
     ["sysmon", "--field", "cmd", "--where", "cmd~delete"]),
]


def run(args):
    return subprocess.run([sys.executable, "-I", STACK] + args,
                          capture_output=True, text=True).stdout


def main():
    if not os.path.exists(STACK):
        sys.exit(f"cannot find stack.py at {STACK}")
    for title, args in STEPS:
        print("=" * 78)
        print(title)
        print("  $ python3 -I stack.py " + " ".join(
            a if " " not in a else f"'{a}'" for a in args))
        print("-" * 78)
        print(run(args).rstrip())
    print("=" * 78)
    print("See answers/README.md for the reconstructed timeline and ATT&CK mapping.")


if __name__ == "__main__":
    main()

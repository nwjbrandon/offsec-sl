#!/usr/bin/env python3
"""SEC-100 Module 11 answer checker (Python standard library only).

Reads your answers from answers.txt and reports, per exercise, whether each
value is correct. It does NOT contain the lab walkthrough -- just the grading.

Usage:
    python3 check.py              # grade ./answers.txt
    python3 check.py myfile.txt   # grade a different file

Run with -I for isolation if you like: python3 -I check.py
"""
import sys


def parse(path):
    """Parse a 'key = value' answer file, ignoring comments and blanks."""
    answers = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, val = line.partition("=")
                answers[key.strip()] = val.strip()
    except FileNotFoundError:
        print(f"[!] Answer file not found: {path}")
        sys.exit(2)
    return answers


# --- normalizers: turn a raw answer into a comparable form -------------------
def as_text(v):
    return v.strip()


def as_lower(v):
    return v.strip().lower()


def as_upper(v):
    return v.strip().upper()


def as_int(v):
    try:
        return int(v.strip())
    except (ValueError, AttributeError):
        return None


# key -> (normalizer, expected-normalized-value, human prompt)
CHECKS = {
    # Exercise 1 -- subnet math
    "q1_net_vlan50":     (as_text,  "172.16.50.0",    "network address of 172.16.50.0/24"),
    "q2_broadcast_dmz":  (as_text,  "172.16.20.255",  "broadcast of 172.16.20.0/24"),
    "q3_usable_slash24": (as_int,   254,              "usable hosts in a /24"),
    "q4_usable_edge":    (as_int,   6,                "usable hosts in 198.51.100.0/29"),
    "q5_subnet_of_db02": (as_text,  "172.16.40.0/24", "subnet containing 172.16.40.11"),
    # Exercise 2 -- zone assignment
    "z_mx01":     (as_lower, "dmz",         "MX01 zone"),
    "z_dhcp01":   (as_lower, "server",      "DHCP01 zone"),
    "z_db02":     (as_lower, "data",        "DB02 zone"),
    "z_idrac01":  (as_lower, "management",  "IDRAC01 zone"),
    "z_vpn_user": (as_lower, "vpn",         "VPN-USER zone"),
    "z_guest":    (as_lower, "guest",       "guest host zone"),
    # Exercise 3 -- flow classification
    "f_internet_web443": (as_lower, "allow", "Internet -> WEB01:443"),
    "f_internet_db3306": (as_lower, "deny",  "Internet -> DB01:3306"),
    "f_wks_proxy":       (as_lower, "allow", "Workstation -> PROXY01:3128"),
    "f_wks_db_direct":   (as_lower, "deny",  "Workstation -> DB01:3306"),
    "f_guest_file":      (as_lower, "deny",  "Guest -> FILE01:445"),
    "f_app_db":          (as_lower, "allow", "APP01 -> DB01:3306"),
    # Exercise 4 -- the weakness
    "weakness_host":      (as_upper, "WEB01",        "dual-homed host"),
    "weakness_bypass_ip": (as_text,  "172.16.30.10", "offending internal interface IP"),
    # Exercise 5 -- container demo
    "docker_flag": (as_text, "FLAG{internal_segment_reachable}", "vault flag"),
    # Exercise 6 -- capstone minimal replacement rule
    "capstone_allowed_src":  (as_upper, "WEB01", "replacement rule source"),
    "capstone_allowed_dst":  (as_upper, "APP01", "replacement rule destination"),
    "capstone_allowed_port": (as_int,   8080,    "replacement rule port"),
}

EXERCISES = [
    ("Exercise 1 - subnet math",
     ["q1_net_vlan50", "q2_broadcast_dmz", "q3_usable_slash24", "q4_usable_edge", "q5_subnet_of_db02"]),
    ("Exercise 2 - zone assignment",
     ["z_mx01", "z_dhcp01", "z_db02", "z_idrac01", "z_vpn_user", "z_guest"]),
    ("Exercise 3 - flow classification",
     ["f_internet_web443", "f_internet_db3306", "f_wks_proxy", "f_wks_db_direct", "f_guest_file", "f_app_db"]),
    ("Exercise 4 - segmentation weakness",
     ["weakness_host", "weakness_bypass_ip"]),
    ("Exercise 5 - container segmentation demo",
     ["docker_flag"]),
    ("Exercise 6 - capstone remediation",
     ["capstone_allowed_src", "capstone_allowed_dst", "capstone_allowed_port"]),
]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "answers.txt"
    answers = parse(path)

    total = 0
    correct = 0
    for title, keys in EXERCISES:
        print(f"\n== {title} ==")
        for key in keys:
            norm, expected, prompt = CHECKS[key]
            total += 1
            raw = answers.get(key, "")
            if not raw:
                print(f"  [ ] {key:22s} not attempted ({prompt})")
                continue
            got = norm(raw)
            if got == expected:
                correct += 1
                print(f"  [OK] {key:22s} {prompt}")
            else:
                print(f"  [X ] {key:22s} wrong ({prompt}) -- you wrote: {raw!r}")

    print(f"\nScore: {correct}/{total} correct.")
    if correct == total:
        print("All correct. You can read the topology, size subnets, classify flows,")
        print("and you found the lateral-movement path. Nice work.")
        return 0
    print("Keep going -- re-read content.md and network.md for the ones still open.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
check.py -- a miniature policy-as-code checker for SEC-100 Module 37
(Cloud Architecture Fundamentals).

It reads a Terraform-plan-style cloud design (a JSON file like infra.json) and
evaluates it against seven secure-architecture rules. It is deliberately simple
and dependency-free (Python standard library only) so you can read exactly what
each rule enforces -- this is what tools like tfsec, checkov and OPA do at scale.

Usage (run from the lab/ directory, isolated mode recommended):

    python3 -I check.py infra.json          # the vulnerable design -> all FAIL
    python3 -I check.py infra-fixed.json     # your corrected design -> all PASS

The checker NEVER tells you how to fix anything -- it only names the rule each
part of the design breaks. When (and only when) every rule passes, it emits the
success marker SEC100{landing_zone_hardened}.
"""
import json
import sys

# Ports that should never be open to the whole internet.
ADMIN_PORTS = {22, 3389}                 # SSH, RDP
DB_PORTS = {5432, 3306, 1433, 1521, 27017, 6379}  # postgres, mysql, mssql, oracle, mongo, redis
OPEN_WORLD = {"0.0.0.0/0", "::/0"}
OK_ENCRYPTION = {"aes256", "aws:kms", "kms"}

results = []


def record(rule, ok, detail):
    results.append((rule, ok))
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag}] {rule:<20}: {detail}")


def _public_subnets(design):
    return {s["name"] for s in design.get("subnets", []) if s.get("public")}


def check_data_store_placement(design):
    """No database may sit in a public subnet or be publicly accessible."""
    public = _public_subnets(design)
    bad = []
    for db in design.get("databases", []):
        if db.get("subnet") in public:
            bad.append(f"'{db['name']}' is in PUBLIC subnet '{db['subnet']}'")
        if db.get("publicly_accessible"):
            bad.append(f"'{db['name']}' is publicly_accessible=true")
    if bad:
        record("data-store-placement", False, "; ".join(bad))
    else:
        record("data-store-placement", True,
               "no database in a public subnet; none publicly accessible")


def _rule_is_open(rule, ports):
    return rule.get("port") in ports and rule.get("cidr") in OPEN_WORLD


def check_admin_port_exposure(design):
    """No security group may allow SSH/RDP from 0.0.0.0/0."""
    bad = [f"'{sg['name']}' allows port {r['port']} from {r['cidr']}"
           for sg in design.get("security_groups", [])
           for r in sg.get("ingress", []) if _rule_is_open(r, ADMIN_PORTS)]
    if bad:
        record("admin-port-exposure", False, "; ".join(bad))
    else:
        record("admin-port-exposure", True, "no SSH/RDP open to 0.0.0.0/0")


def check_db_port_exposure(design):
    """No security group may allow a database port from 0.0.0.0/0."""
    bad = [f"'{sg['name']}' allows port {r['port']} from {r['cidr']}"
           for sg in design.get("security_groups", [])
           for r in sg.get("ingress", []) if _rule_is_open(r, DB_PORTS)]
    if bad:
        record("db-port-exposure", False, "; ".join(bad))
    else:
        record("db-port-exposure", True, "no database port open to 0.0.0.0/0")


def check_bucket_encryption(design):
    """Every bucket must have server-side encryption."""
    bad = [f"'{b['name']}' has encryption={b.get('encryption', 'none')}"
           for b in design.get("buckets", [])
           if str(b.get("encryption", "none")).lower() not in OK_ENCRYPTION]
    if bad:
        record("bucket-encryption", False, "; ".join(bad))
    else:
        record("bucket-encryption", True, "all buckets encrypted")


def check_bucket_public_access(design):
    """Every bucket must block public access."""
    bad = [f"'{b['name']}' has block_public_access=false"
           for b in design.get("buckets", []) if not b.get("block_public_access")]
    if bad:
        record("bucket-public-access", False, "; ".join(bad))
    else:
        record("bucket-public-access", True, "all buckets block public access")


def _as_list(x):
    return x if isinstance(x, list) else [x]


def check_iam_least_privilege(design):
    """No IAM statement may grant Action=* together with Resource=*."""
    bad = []
    for role in design.get("iam_roles", []):
        for st in role.get("policy", {}).get("Statement", []):
            if st.get("Effect") != "Allow":
                continue
            action_star = any(a == "*" for a in _as_list(st.get("Action", [])))
            resource_star = any(r == "*" for r in _as_list(st.get("Resource", [])))
            if action_star and resource_star:
                sid = st.get("Sid", "(no Sid)")
                bad.append(f"role '{role['name']}' statement '{sid}' grants Action=* on Resource=*")
    if bad:
        record("iam-least-privilege", False, "; ".join(bad))
    else:
        record("iam-least-privilege", True, "no wildcard admin statements")


def check_audit_logging(design):
    """Audit logging (CloudTrail-style) must be enabled."""
    enabled = bool(design.get("logging", {}).get("cloudtrail_enabled"))
    if enabled:
        record("audit-logging", True, "audit logging enabled")
    else:
        record("audit-logging", False, "CloudTrail/audit logging is disabled")


CHECKS = [
    check_data_store_placement,
    check_admin_port_exposure,
    check_db_port_exposure,
    check_bucket_encryption,
    check_bucket_public_access,
    check_iam_least_privilege,
    check_audit_logging,
]


def main(argv):
    path = argv[1] if len(argv) > 1 else "infra.json"
    try:
        with open(path, "r", encoding="utf-8") as f:
            design = json.load(f)
    except FileNotFoundError:
        print(f"error: design file not found: {path}")
        return 2
    except json.JSONDecodeError as e:
        print(f"error: {path} is not valid JSON: {e}")
        return 2

    print(f"Reviewing design: {path}\n")
    for check in CHECKS:
        check(design)

    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    print()
    if passed == total:
        print(f"Result: ALL {total} checks PASSED.")
        print("MARKER: SEC100{landing_zone_hardened}")
        return 0
    failed = total - passed
    print(f"Result: {failed} of {total} checks FAILED. "
          "No marker emitted until the design passes.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""
s3sim.py -- a tiny, OFFLINE, standard-library-only simulator of the S3
ENUMERATION and anonymous-read behaviour this lab needs. Use it when you cannot
or do not want to run Docker/LocalStack. It mirrors the SHAPE of the attacker's
`aws s3` commands so the lesson is identical: list a bucket, read an object with
NO credentials, and see which buckets leak.

Everything is local. Object bodies are read from the ./data/ files, so the flags
are identical to the LocalStack path. No network, no credentials, no external
calls.

Run with:   python3 -I s3sim.py <command> ...
('-I' isolates it from the current directory / env so it is reproducible.)

Commands (a deliberate subset of the attacker's `aws s3` usage):
  ls <bucket> [--anonymous]              list objects in a bucket
  cat s3://<bucket>/<key> [--anonymous]  read an object to stdout
  get-bucket-policy <bucket>             show the bucket's access policy
  status                                 show every bucket's public/private state

'--anonymous' (equivalent to the real CLI's --no-sign-request) means "send with
NO credentials", exactly what any internet user can do. Anonymous reads succeed
ONLY on a bucket whose policy allows Principal "*" to s3:GetObject. Otherwise you
get AccessDenied (403) -- the same result a correctly-locked bucket gives.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

# The seeded environment, identical to seed.sh. public=True models a bucket
# policy that allows Principal "*" to read (the misconfiguration).
BUCKETS = {
    "billingco-public-web": {
        "public": True,
        "objects": {"index.html": ("inline", "<!doctype html><title>BillingCo</title><h1>BillingCo</h1>\n")},
    },
    "billingco-backups": {
        "public": True,  # THE MISTAKE: sensitive data in a public bucket
        "objects": {
            "reports/quarterly-report.csv": ("file", "quarterly-report.csv"),
            "db/db-backup-2026-11.sql.txt": ("file", "db-backup-2026-11.sql.txt"),
        },
    },
    "billingco-private-logs": {
        "public": False,  # correctly private
        "objects": {"internal/audit.log": ("file", "db-backup-2026-11.sql.txt")},
    },
}


def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def object_body(spec):
    kind, val = spec
    if kind == "inline":
        return val
    with open(os.path.join(DATA, val), "r", encoding="utf-8") as fh:
        return fh.read()


def cmd_ls(args):
    anon = "--anonymous" in args or "--no-sign-request" in args
    rest = [a for a in args if not a.startswith("--")]
    if not rest:
        die("usage: s3sim.py ls <bucket> [--anonymous]")
    bucket = rest[0].replace("s3://", "").rstrip("/")
    if bucket not in BUCKETS:
        die(f"NoSuchBucket: {bucket}")
    b = BUCKETS[bucket]
    if anon and not b["public"]:
        die(f"AccessDenied (403): anonymous ListBucket on '{bucket}' is denied")
    for key in sorted(b["objects"]):
        print(key)


def cmd_cat(args):
    anon = "--anonymous" in args or "--no-sign-request" in args
    rest = [a for a in args if not a.startswith("--")]
    if not rest:
        die("usage: s3sim.py cat s3://<bucket>/<key> [--anonymous]")
    uri = rest[0].replace("s3://", "")
    if "/" not in uri:
        die("object URI must be s3://<bucket>/<key>")
    bucket, key = uri.split("/", 1)
    if bucket not in BUCKETS:
        die(f"NoSuchBucket: {bucket}")
    b = BUCKETS[bucket]
    if anon and not b["public"]:
        die(f"AccessDenied (403): anonymous GetObject on 's3://{bucket}/{key}' is denied")
    if key not in b["objects"]:
        die(f"NoSuchKey: {key}")
    sys.stdout.write(object_body(b["objects"][key]))


def cmd_policy(args):
    if not args:
        die("usage: s3sim.py get-bucket-policy <bucket>")
    bucket = args[0].replace("s3://", "").rstrip("/")
    if bucket not in BUCKETS:
        die(f"NoSuchBucket: {bucket}")
    if BUCKETS[bucket]["public"]:
        print('{"Statement":[{"Effect":"Allow","Principal":"*",'
              '"Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*"}]}' % bucket)
    else:
        die("NoSuchBucketPolicy: the bucket does not have a policy (not public)")


def cmd_status(_args):
    print(f"{'BUCKET':<26} {'PUBLIC?':<8} OBJECTS")
    for name, b in BUCKETS.items():
        print(f"{name:<26} {('YES' if b['public'] else 'no'):<8} {len(b['objects'])}")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cmd, args = sys.argv[1], sys.argv[2:]
    {
        "ls": cmd_ls,
        "cat": cmd_cat,
        "get-bucket-policy": cmd_policy,
        "status": cmd_status,
    }.get(cmd, lambda a: die(f"unknown command: {cmd}", 2))(args)


if __name__ == "__main__":
    main()

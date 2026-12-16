#!/usr/bin/env python3
"""
cloudsim.py -- a tiny, OFFLINE, standard-library-only simulator of the bits of
AWS S3 and IAM this lab needs. Use it when you cannot or do not want to run
Docker/LocalStack. It mirrors the SHAPE of the AWS CLI commands in the lab so
the lesson is identical: create a bucket, store an object, open it to the
world (the classic misconfiguration), prove the exposure, then fix it.

Everything is local. State lives in ./.cloudsim/state.json next to where you
run this. No network, no credentials, no external calls.

Run with:   python3 -I cloudsim.py <command> ...
('-I' isolates it from the current directory / env so it is reproducible.)

Commands (a deliberate subset of `aws s3` / `aws s3api`):
  reset                                  wipe all simulator state
  mb <bucket>                            make a bucket (private by default)
  ls [bucket]                            list buckets, or objects in a bucket
  put <bucket> <key> <file>              upload a local file as an object
  get <bucket> <key> [--anonymous]       read an object; --anonymous = no creds
  put-bucket-policy <bucket> <file.json> attach a bucket policy from a JSON file
  get-bucket-policy <bucket>             print the attached bucket policy
  delete-bucket-policy <bucket>          remove the bucket policy
  block-public <bucket>                  turn ON "block public access" (the fix)
  unblock-public <bucket>                turn OFF "block public access"
  status <bucket>                        show the bucket's security state
  iam-eval <policy.json> <action> <res>  evaluate: would this policy ALLOW it?

An access decision for `get --anonymous` models real S3 closely enough for the
lesson: anonymous reads succeed ONLY IF the bucket does NOT block public access
AND a bucket-policy statement Allows s3:GetObject (or s3:* or *) to Principal "*"
for a Resource that matches the object. Otherwise: AccessDenied (403).
"""
import json
import os
import sys

STATE_DIR = os.path.join(os.getcwd(), ".cloudsim")
STATE_FILE = os.path.join(STATE_DIR, "state.json")


def load():
    if not os.path.exists(STATE_FILE):
        return {"buckets": {}}
    with open(STATE_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save(state):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def get_bucket(state, name):
    b = state["buckets"].get(name)
    if b is None:
        die(f"NoSuchBucket: {name}")
    return b


def action_matches(statement_actions, wanted):
    """Does a statement's Action list cover the wanted action (e.g. s3:GetObject)?"""
    if isinstance(statement_actions, str):
        statement_actions = [statement_actions]
    for a in statement_actions:
        if a == "*" or a == wanted:
            return True
        # crude service wildcard, e.g. "s3:*"
        if a.endswith(":*") and wanted.startswith(a[:-1]):
            return True
    return False


def resource_matches(statement_resources, arn):
    if isinstance(statement_resources, str):
        statement_resources = [statement_resources]
    for r in statement_resources:
        if r == "*" or r == arn:
            return True
        if r.endswith("/*") and arn.startswith(r[:-1]):
            return True
    return False


def principal_is_anonymous(principal):
    """True if the statement grants to everyone (Principal '*' or {'AWS':'*'})."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for v in principal.values():
            if v == "*" or (isinstance(v, list) and "*" in v):
                return True
    return False


def anonymous_allowed(bucket, arn):
    """Model S3's anonymous-read decision for the object ARN."""
    if bucket.get("block_public"):
        return False, "blocked by public-access-block"
    policy = bucket.get("policy")
    if not policy:
        return False, "no bucket policy grants anonymous read (default deny)"
    for st in policy.get("Statement", []):
        if st.get("Effect") != "Allow":
            continue
        if not principal_is_anonymous(st.get("Principal")):
            continue
        if not action_matches(st.get("Action"), "s3:GetObject"):
            continue
        if not resource_matches(st.get("Resource"), arn):
            continue
        return True, f"allowed by statement {st.get('Sid', '(no Sid)')!r} (Principal '*')"
    return False, "no matching anonymous Allow statement (default deny)"


# ---- commands ------------------------------------------------------------

def cmd_reset(args):
    if os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)
    print("state reset")


def cmd_mb(args):
    state = load()
    name = args[0]
    if name in state["buckets"]:
        die(f"BucketAlreadyExists: {name}")
    state["buckets"][name] = {"objects": {}, "policy": None, "block_public": False}
    save(state)
    print(f"make_bucket: {name}")


def cmd_ls(args):
    state = load()
    if not args:
        for name in state["buckets"]:
            print(name)
        return
    b = get_bucket(state, args[0])
    for key, meta in b["objects"].items():
        print(f"{meta['size']:>10}  {key}")


def cmd_put(args):
    state = load()
    bucket, key, path = args[0], args[1], args[2]
    b = get_bucket(state, bucket)
    with open(path, "r", encoding="utf-8") as f:
        data = f.read()
    b["objects"][key] = {"size": len(data.encode("utf-8")), "body": data}
    save(state)
    print(f"upload: {path} to s3://{bucket}/{key}")


def cmd_get(args):
    state = load()
    anonymous = "--anonymous" in args
    args = [a for a in args if a != "--anonymous"]
    bucket, key = args[0], args[1]
    b = get_bucket(state, bucket)
    if key not in b["objects"]:
        die(f"NoSuchKey: {key}")
    arn = f"arn:aws:s3:::{bucket}/{key}"
    if anonymous:
        ok, reason = anonymous_allowed(b, arn)
        if not ok:
            print(f"AccessDenied (HTTP 403): {reason}", file=sys.stderr)
            sys.exit(3)
        print(f"# anonymous read {reason}", file=sys.stderr)
    # owner (non-anonymous) is always allowed
    sys.stdout.write(b["objects"][key]["body"])
    if not b["objects"][key]["body"].endswith("\n"):
        sys.stdout.write("\n")


def cmd_put_bucket_policy(args):
    state = load()
    bucket, path = args[0], args[1]
    b = get_bucket(state, bucket)
    with open(path, "r", encoding="utf-8") as f:
        policy = json.load(f)
    b["policy"] = policy
    save(state)
    print(f"put-bucket-policy: {bucket}")


def cmd_get_bucket_policy(args):
    state = load()
    b = get_bucket(state, args[0])
    if not b["policy"]:
        die("NoSuchBucketPolicy")
    print(json.dumps(b["policy"], indent=2))


def cmd_delete_bucket_policy(args):
    state = load()
    b = get_bucket(state, args[0])
    b["policy"] = None
    save(state)
    print(f"delete-bucket-policy: {args[0]}")


def cmd_block_public(args):
    state = load()
    b = get_bucket(state, args[0])
    b["block_public"] = True
    save(state)
    print(f"block-public-access: ENABLED on {args[0]}")


def cmd_unblock_public(args):
    state = load()
    b = get_bucket(state, args[0])
    b["block_public"] = False
    save(state)
    print(f"block-public-access: DISABLED on {args[0]}")


def cmd_status(args):
    state = load()
    name = args[0]
    b = get_bucket(state, name)
    print(f"bucket: {name}")
    print(f"  objects       : {len(b['objects'])}  ({', '.join(b['objects']) or 'none'})")
    print(f"  block_public  : {b['block_public']}")
    print(f"  bucket_policy : {'present' if b['policy'] else 'none'}")
    # evaluate anonymous read of each object
    for key in b["objects"]:
        arn = f"arn:aws:s3:::{name}/{key}"
        ok, reason = anonymous_allowed(b, arn)
        verdict = "PUBLIC (anyone can read)" if ok else "private"
        print(f"  anon read {key:<16}: {verdict} -- {reason}")


def cmd_iam_eval(args):
    """Evaluate whether a standalone IAM/identity policy would ALLOW action on resource.
    Models IAM's logic: explicit Deny wins; else an Allow; else implicit Deny."""
    path, action, resource = args[0], args[1], args[2]
    with open(path, "r", encoding="utf-8") as f:
        policy = json.load(f)
    allow = False
    deny = False
    for st in policy.get("Statement", []):
        if not action_matches(st.get("Action"), action):
            continue
        if not resource_matches(st.get("Resource"), resource):
            continue
        if st.get("Effect") == "Deny":
            deny = True
        elif st.get("Effect") == "Allow":
            allow = True
    if deny:
        print(f"DENY  (explicit) : {action} on {resource}")
    elif allow:
        print(f"ALLOW            : {action} on {resource}")
    else:
        print(f"DENY  (implicit) : {action} on {resource}  (no matching Allow)")


COMMANDS = {
    "reset": cmd_reset,
    "mb": cmd_mb,
    "ls": cmd_ls,
    "put": cmd_put,
    "get": cmd_get,
    "put-bucket-policy": cmd_put_bucket_policy,
    "get-bucket-policy": cmd_get_bucket_policy,
    "delete-bucket-policy": cmd_delete_bucket_policy,
    "block-public": cmd_block_public,
    "unblock-public": cmd_unblock_public,
    "status": cmd_status,
    "iam-eval": cmd_iam_eval,
}


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd = argv[0]
    if cmd not in COMMANDS:
        die(f"unknown command: {cmd}\nrun with --help for the command list")
    COMMANDS[cmd](argv[1:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

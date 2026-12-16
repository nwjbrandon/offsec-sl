#!/usr/bin/env bash
#
# seed.sh -- plant the vulnerable cloud environment into LocalStack for
# SEC-100 Module 22. Safe and local: every call goes to the LocalStack endpoint
# on 127.0.0.1:4566, never to real AWS. Throwaway credentials are used.
#
# Run AFTER `docker compose up -d`:
#     bash seed.sh
#
# It creates three buckets so you can practise enumeration and see the contrast:
#   billingco-public-web   - legitimately public (a static-site asset)   [OK]
#   billingco-backups      - MISCONFIGURED public (holds a report+backup) [BUG]
#   billingco-private-logs - correctly private (anonymous read denied)    [OK]
#
# This script PLANTS the misconfiguration on purpose. Finding and reading it is
# your job (see README.md). Re-running the script is harmless (idempotent).
set -euo pipefail

ENDPOINT="http://localhost:4566"
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-test}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-test}"
export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-us-east-1}"

aws_() { aws --endpoint-url="$ENDPOINT" "$@"; }

make_public() {
  # Attach a bucket policy that allows ANYONE (Principal "*") to read objects.
  # This is the classic mistake the attacker exploits.
  local bucket="$1"
  local policy
  policy=$(cat <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "PublicReadEveryone",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${bucket}/*" }
  ]
}
JSON
)
  aws_ s3api put-bucket-policy --bucket "$bucket" --policy "$policy"
}

echo "[*] Creating buckets..."
for b in billingco-public-web billingco-backups billingco-private-logs; do
  aws_ s3api create-bucket --bucket "$b" >/dev/null 2>&1 || true
done

echo "[*] Uploading objects..."
# Benign public static-site asset:
printf '<!doctype html><title>BillingCo</title><h1>BillingCo</h1>\n' > /tmp/m22-index.html
aws_ s3 cp /tmp/m22-index.html s3://billingco-public-web/index.html >/dev/null

# The mistake: sensitive objects dropped into a bucket that gets made public.
aws_ s3 cp data/quarterly-report.csv   s3://billingco-backups/reports/quarterly-report.csv >/dev/null
aws_ s3 cp data/db-backup-2026-11.sql.txt s3://billingco-backups/db/db-backup-2026-11.sql.txt >/dev/null

# A correctly-private bucket for contrast:
aws_ s3 cp data/db-backup-2026-11.sql.txt s3://billingco-private-logs/internal/audit.log >/dev/null

echo "[*] Applying PUBLIC bucket policies (the misconfiguration lives here)..."
make_public billingco-public-web
make_public billingco-backups
# billingco-private-logs is deliberately left WITHOUT a public policy.

rm -f /tmp/m22-index.html
echo
echo "[+] Seed complete. Buckets to investigate (one is leaking sensitive data):"
echo "      billingco-public-web  billingco-backups  billingco-private-logs"
echo "[+] Start enumerating with:  aws --endpoint-url=$ENDPOINT --no-sign-request s3 ls s3://<bucket>/"

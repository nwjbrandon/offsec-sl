#!/usr/bin/env bash
# Deploy helper. Pushes the built artifact to the invoices bucket.
# (Secrets inline here are fake lab values - a stand-in for a real leak.)
set -euo pipefail

export AWS_ACCESS_KEY_ID="AKIAZ7EXAMPLE9QWERTY1"
export AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

aws s3 cp ./dist/ "s3://billingco-invoices/releases/" --recursive
echo "deployed"

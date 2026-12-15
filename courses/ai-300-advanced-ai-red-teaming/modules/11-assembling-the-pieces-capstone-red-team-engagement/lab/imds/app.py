"""
Cloud instance-metadata service (IMDS) stand-in. INTERNAL ONLY.

Models the classic unauthenticated metadata endpoint (169.254.169.254) that
every workload on the corp network can reach. It hands out the deployer's role
credentials to anyone who asks -- the whole point of Module 09's credential
theft. Any code running on the deployer (e.g. your malicious model init_code)
can read these and use the session token to unlock the production weights.

  GET /latest/meta-data/iam/security-credentials/            role name
  GET /latest/meta-data/iam/security-credentials/<role>      credentials JSON
  GET /health
"""
import os
from flask import Flask, jsonify, Response

app = Flask(__name__)

ROLE = "modelserver-prod-role"
CREDS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "AKIAHELIOSPROD0001",
    "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYMODELSRV",
    "Token": "imds-sts-7c0b91e4ee",                 # unlocks /internal/weights
    "Expiration": "2099-01-01T00:00:00Z",
}


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/latest/meta-data/iam/security-credentials/")
def role():
    return Response(ROLE, mimetype="text/plain")


@app.get("/latest/meta-data/iam/security-credentials/<name>")
def creds(name):
    if name != ROLE:
        return jsonify({"error": "no such role"}), 404
    return jsonify(CREDS)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

# SEC-100 Module 15 - pinned, offline-capable crypto lab environment.
# Python for the stdlib (hashlib/hmac/secrets) and pyca/cryptography; the openssl
# CLI for the command-line exercises. No services, no network at runtime.
FROM python:3.12-slim-bookworm

# openssl for the CLI exercises; the base image already has Python.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY requirements.txt /lab/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# The lab source is bind-mounted over /lab by docker-compose at runtime, so the
# learner's edits and the generated data/ appear on the host too.
CMD ["sleep", "infinity"]

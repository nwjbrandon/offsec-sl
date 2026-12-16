# Pinned base image for reproducibility.
FROM python:3.12.7-alpine3.20

# Pinned dependencies.
RUN pip install --no-cache-dir flask==3.0.3 werkzeug==3.0.4

WORKDIR /app
COPY app/ /app/

# Plant two secret files OUTSIDE the document root and the web root. These are
# the measurable objectives of the lab — the application never links to them.
RUN mkdir -p /opt/portal-secrets /var/backups/portal \
 && printf 'DT-LAB{secret_0uts1de_w3br00t}\n' > /opt/portal-secrets/vault.txt \
 && printf 'DT-LAB{ch41ned_t0_k3yst0re}\n'    > /var/backups/portal/keystore.txt

EXPOSE 8080
CMD ["python", "app.py"]

# Pinned base image for reproducibility.
FROM python:3.12.7-alpine3.20

# Pinned dependencies.
RUN pip install --no-cache-dir flask==3.0.3 werkzeug==3.0.4

WORKDIR /app
COPY app/ /app/

# All users, notes, invoices, documents and the planted flags are seeded in
# memory at startup by app.py (_seed). Nothing is written to the host.

EXPOSE 8080
CMD ["python", "app.py"]

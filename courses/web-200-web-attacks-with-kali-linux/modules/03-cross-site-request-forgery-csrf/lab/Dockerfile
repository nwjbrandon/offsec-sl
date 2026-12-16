# WEB-200 Module 03 - ACME Bank (intentionally CSRF-vulnerable training target).
# Local lab only. Pinned for reproducibility.
FROM python:3.12-slim

RUN pip install --no-cache-dir flask==3.0.3

WORKDIR /app
COPY app.py /app/app.py

EXPOSE 8080
CMD ["python", "app.py"]

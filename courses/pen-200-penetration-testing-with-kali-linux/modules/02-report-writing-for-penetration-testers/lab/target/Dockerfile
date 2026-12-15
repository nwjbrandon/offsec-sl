# PEN-200 Module 02 - intentionally vulnerable practice target.
# Pinned base image for reproducibility. Standard-library only; no pip install.
FROM python:3.12-slim

# iputils-ping provides the `ping` binary the (vulnerable) /diag/ping calls.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY app.py /app/app.py

EXPOSE 8080
CMD ["python3", "/app/app.py"]

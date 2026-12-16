# Intentionally vulnerable XXE target. LOCAL LAB ONLY — never expose this beyond 127.0.0.1.
FROM python:3.12.8-slim-bookworm

WORKDIR /opt/app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Planted secrets the exercises retrieve. These stand in for the kind of file an XXE would leak
# in the real world (credentials, tokens, config). All single-line on purpose so they survive
# being carried inside a URL query string during out-of-band exfiltration.
RUN mkdir -p /opt/app/secret
RUN printf 'WEB200-XXE-INBAND-7c1f9a2b' > /opt/app/secret/local.txt \
 && printf 'WEB200-XXE-ERROR-a9b4e60d' > /opt/app/secret/error.txt \
 && printf 'WEB200-XXE-OOB-3e5d81f4' > /opt/app/secret/oob.txt \
 && chmod 0444 /opt/app/secret/*.txt

COPY app.py .

EXPOSE 8080
CMD ["python3", "app.py"]

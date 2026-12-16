# Pinned for reproducibility. Standard library only - no pip install, no network at build.
FROM python:3.11.9-slim-bookworm
WORKDIR /app
COPY dns_server.py /app/dns_server.py
EXPOSE 5353/udp
CMD ["python3", "-u", "dns_server.py"]

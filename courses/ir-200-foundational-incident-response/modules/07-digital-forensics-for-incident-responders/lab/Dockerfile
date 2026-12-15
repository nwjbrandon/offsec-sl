# IR-200 Module 07 forensic toolbox + grader.
# Base pinned to Debian bookworm (ships The Sleuth Kit 4.11.x).
FROM debian:bookworm-20241202-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      sleuthkit \
      xxd \
      python3 \
      python3-pip \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Flask pinned for a reproducible grader. --break-system-packages because the
# base is an externally-managed Debian python; this image does nothing else.
RUN pip3 install --no-cache-dir --break-system-packages "flask==3.0.3"

WORKDIR /app
COPY app/grader.py /app/grader.py

ENV DATA_DIR=/data
EXPOSE 5000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/health').status==200 else 1)"

CMD ["python3", "/app/grader.py"]

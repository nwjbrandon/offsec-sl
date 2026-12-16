# Attacker / recon workstation for the SEC-100 Module 18 lab.
# Pinned base for reproducibility; all tools come from Debian 12 (bookworm).
FROM debian:12.8-slim

ENV DEBIAN_FRONTEND=noninteractive

# nmap        - port scanning / service & version detection
# curl         - HTTP client / header + banner inspection
# whatweb      - web-stack fingerprinting
# gobuster     - directory/file brute-forcing
# smbclient    - SMB share enumeration
# dnsutils     - dig / nslookup for DNS queries
# netcat-openbsd - raw TCP banner grabbing (nc)
# iputils-ping - ping, for sanity checks
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        curl \
        ca-certificates \
        whatweb \
        gobuster \
        smbclient \
        dnsutils \
        netcat-openbsd \
        iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
CMD ["sleep", "infinity"]

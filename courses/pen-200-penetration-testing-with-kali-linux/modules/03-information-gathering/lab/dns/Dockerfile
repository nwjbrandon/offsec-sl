# PEN-200 M03 - authoritative nameserver for the fake "corp.lab" zone.
# Misconfigured on purpose: it allows a zone transfer (AXFR) to anyone, which
# hands an attacker the entire DNS inventory in one request.
FROM debian:bookworm-20241202-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends bind9 bind9-utils \
 && rm -rf /var/lib/apt/lists/*

COPY named.conf.local /etc/bind/named.conf.local
COPY named.conf.options /etc/bind/named.conf.options
COPY db.corp.lab /etc/bind/db.corp.lab

EXPOSE 53 53/udp
# -g: run in foreground and log to stderr.
CMD ["/usr/sbin/named", "-g", "-c", "/etc/bind/named.conf"]

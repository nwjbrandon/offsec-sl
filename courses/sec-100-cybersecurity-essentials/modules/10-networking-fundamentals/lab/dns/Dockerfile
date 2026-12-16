# DNS server for the Networking Fundamentals lab.
# dnsmasq, authoritative for the made-up zone "intranet.lab". No upstream
# resolver is configured, so it answers ONLY for what we define -- fully offline.
# Pinned alpine tag for reproducibility.
FROM alpine:3.20

RUN apk add --no-cache dnsmasq

COPY dnsmasq.conf /etc/dnsmasq.conf

EXPOSE 53/udp 53/tcp

# -k keeps dnsmasq in the foreground so it is container PID 1.
ENTRYPOINT ["dnsmasq", "-k", "--conf-file=/etc/dnsmasq.conf"]

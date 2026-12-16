# Client toolbox for the Networking Fundamentals lab.
# A small Debian box with the standard networking diagnostic tools. You exec
# into this container and run every exercise from here.
# Pinned to a dated Debian 12 (bookworm) slim snapshot for reproducibility.
FROM debian:bookworm-20241202-slim

ENV DEBIAN_FRONTEND=noninteractive

# Preseed so the tshark/wireshark install does not prompt; we run as root in the
# container, so the setuid-helper question is irrelevant.
RUN echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
        traceroute \
        dnsutils \
        curl \
        wget \
        netcat-openbsd \
        tcpdump \
        tshark \
        net-tools \
        ca-certificates \
        less \
    && rm -rf /var/lib/apt/lists/*

# Tools provided:
#   iproute2        -> ip, ss
#   iputils-ping    -> ping
#   traceroute      -> traceroute
#   dnsutils        -> dig, nslookup
#   curl, wget      -> HTTP retrieval
#   netcat-openbsd  -> nc (raw TCP)
#   tcpdump, tshark -> packet capture / decode
#   net-tools       -> netstat, arp (legacy equivalents)

CMD ["sleep", "infinity"]

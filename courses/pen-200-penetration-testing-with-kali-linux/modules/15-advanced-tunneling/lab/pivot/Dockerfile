# PEN-200 Module 15 - pivot (dual-homed jump host).
# A box you have "already compromised": it sits on BOTH the dmz (reachable from
# Kali) and the internal network (not reachable from Kali). You are given SSH
# credentials for it; everything you do to reach the internal segment rides
# through this host.
FROM debian:12-slim

ARG CHISEL_VERSION=1.9.1

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server openssh-client curl ca-certificates \
        iproute2 iputils-ping netcat-traditional gzip \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) asset="linux_amd64" ;; \
      arm64) asset="linux_arm64" ;; \
      *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/chisel.gz \
      "https://github.com/jpillora/chisel/releases/download/v${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_${asset}.gz"; \
    gunzip /tmp/chisel.gz; install -m 0755 /tmp/chisel /usr/local/bin/chisel; rm -f /tmp/chisel*

# Operator account the learner is "handed" at the start of the engagement.
RUN useradd -m -s /bin/bash operator && echo 'operator:operator123' | chpasswd \
    && mkdir -p /run/sshd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?AllowTcpForwarding.*/AllowTcpForwarding yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?GatewayPorts.*/GatewayPorts clientspecified/' /etc/ssh/sshd_config \
    && ssh-keygen -A

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]

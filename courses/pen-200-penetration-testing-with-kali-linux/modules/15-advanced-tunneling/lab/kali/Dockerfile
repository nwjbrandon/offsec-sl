# PEN-200 Module 15 - attacker box.
# Pinned Kali rolling plus the tunnelling toolkit this module needs:
#   openssh-client  -> ssh -L / -R / -D, ProxyJump (-J)
#   openssh-server  -> catch reverse (-R) tunnels initiated from the pivot
#   proxychains4    -> force non-proxy-aware tools through a SOCKS pivot
#   nmap, curl, nc  -> enumerate and read services across the tunnel
#   chisel          -> TCP/UDP-over-HTTP tunnelling when SSH is not available
#
# Kali is a rolling distribution, so the base tag is :latest; the first build
# touches the network to install packages and fetch the pinned chisel release.
# Everything after that runs offline.
FROM kalilinux/kali-rolling:latest

ARG CHISEL_VERSION=1.9.1

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-client openssh-server proxychains4 \
        nmap curl netcat-traditional iproute2 iputils-ping \
        python3 ca-certificates gzip \
    && rm -rf /var/lib/apt/lists/*

# Pinned chisel, matched to the build architecture (amd64 or arm64).
RUN set -eux; arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) asset="linux_amd64" ;; \
      arm64) asset="linux_arm64" ;; \
      *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/chisel.gz \
      "https://github.com/jpillora/chisel/releases/download/v${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_${asset}.gz"; \
    gunzip /tmp/chisel.gz; install -m 0755 /tmp/chisel /usr/local/bin/chisel; rm -f /tmp/chisel*

# A local attacker account so the pivot can SSH *back* to Kali for reverse tunnels.
RUN useradd -m -s /bin/bash kali && echo 'kali:kali' | chpasswd \
    && mkdir -p /run/sshd \
    && sed -i 's/^#\?GatewayPorts.*/GatewayPorts clientspecified/' /etc/ssh/sshd_config \
    && ssh-keygen -A

# Point proxychains at a SOCKS listener on localhost:1080 by default (quiet mode).
RUN printf '%s\n' \
    'strict_chain' 'proxy_dns' 'quiet_mode' \
    '[ProxyList]' 'socks5 127.0.0.1 1080' > /etc/proxychains4.conf

WORKDIR /opt/work
CMD ["sleep", "infinity"]

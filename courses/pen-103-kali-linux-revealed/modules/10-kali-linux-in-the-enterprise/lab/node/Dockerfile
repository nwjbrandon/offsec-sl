# PEN-103 Module 10 - "managed node" image for the enterprise-Kali lab.
#
# Each node is an ordinary Kali host in the fleet. Ansible is AGENTLESS, so the
# only things a managed node needs are (a) an SSH server to receive connections
# and (b) Python 3 for the pushed modules to run. No Ansible is installed here.
#
# The node runs sshd as PID 1 and accepts key-based root login only; the public
# key is injected at setup time (setup.sh) from the control node. Pinned to the
# official Kali rolling image (pin the digest for a reproducible build).
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server \
        python3 \
        ca-certificates \
        iproute2 iputils-ping \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# sshd needs /run/sshd; allow root login by KEY ONLY (never password).
RUN mkdir -p /run/sshd /root/.ssh \
    && chmod 700 /root/.ssh \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config

EXPOSE 22

# Run sshd in the foreground (-D) with logging to stderr (-e) so it is PID 1.
CMD ["/usr/sbin/sshd", "-D", "-e"]

# PEN-200 Module 14 - Linux Privilege Escalation lab target.
# Deliberately misconfigured. LOCAL, LEGAL, OWN-MACHINE USE ONLY.
#
# Pinned to the 22.04 tag. For a byte-for-byte reproducible build, replace the
# line below with a digest pin, e.g.:
#   FROM ubuntu:22.04@sha256:<digest-from-docker-image-inspect>
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Tools the lab needs: sudo, cron, sshd, an editor, python, process tools,
# gcc (to build the SUID helper), libcap2-bin (setcap), and openssh-client for
# the key-harvest exercise.
RUN apt-get update && apt-get install -y --no-install-recommends \
        sudo cron openssh-server openssh-client \
        vim less nano \
        python3 gcc libc6-dev libcap2-bin \
        procps iproute2 iputils-ping net-tools curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Provision users, flags and the six intentional misconfigurations at build time.
COPY build/ /tmp/build/
RUN chmod +x /tmp/build/provision.sh && /tmp/build/provision.sh && rm -f /tmp/build/netcheck.c

COPY entrypoint.sh /usr/local/sbin/entrypoint.sh
RUN chmod 0755 /usr/local/sbin/entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]

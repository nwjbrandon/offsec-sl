# PEN-103 Module 10 - "control node" image for the enterprise-Kali lab.
#
# This is the machine you drive the fleet from: it has Ansible (agentless,
# push-over-SSH config management), an SSH client, equivs (to build a custom
# metapackage) and debconf tooling (to validate a preseed file). It manages the
# 'node' containers over the private lab network; nothing here runs on the
# managed hosts themselves - that is the whole point of "agentless".
#
# Pinned to the official Kali rolling image. kali-rolling moves over time; for a
# fully reproducible build, pin the digest (see lab/README.md "Reproducibility").
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ansible \
        openssh-client \
        equivs \
        debconf-utils \
        ca-certificates \
        iproute2 iputils-ping \
        less nano \
        python3 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# A private key is generated here at setup time (setup.sh), never baked in.
RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh

# The Ansible project (inventory, playbook, metapackage control file) lives here;
# this is your working directory when you 'docker exec' in.
COPY ansible/ /root/lab/
WORKDIR /root/lab

# No daemon needed on the control node - you work inside it with 'docker exec'.
CMD ["sleep", "infinity"]

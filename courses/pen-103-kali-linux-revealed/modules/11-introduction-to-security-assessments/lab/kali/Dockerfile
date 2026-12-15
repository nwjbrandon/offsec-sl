# PEN-103 Module 11 - "attacker" image for the Introduction to Security
# Assessments lab.
#
# This is the Kali box you run the gentle, authorized, NON-INTRUSIVE assessment
# from. It carries the small set of phase 1-3 tools the module teaches:
#   - nmap        -> host discovery + port/service enumeration
#   - whatweb     -> web application fingerprinting
#   - nikto       -> safe automated web-server checks
#   - curl        -> read raw HTTP responses / headers yourself
#   - dnsutils    -> getent/host/dig for resolving the in-scope target
# No exploitation tooling is installed: this lab stops at enumeration + analysis
# + reporting. You work inside the container with `docker exec`.
#
# Image tag is PINNED to the official Kali rolling image. kali-rolling moves over
# time; for a fully reproducible build, pin the digest (see lab/README.md
# "Reproducibility / pinning"). The container needs outbound internet ONLY at
# build time (to install these tools); the exercises themselves only talk to the
# local 'target' container on the private lab network.
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        whatweb \
        nikto \
        curl \
        dnsutils \
        ca-certificates \
        iproute2 iputils-ping \
        jq less nano procps \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Your working directory when you `docker exec` in. Write your deliverables here
# (scope.md, findings table, report.md) - they live only inside the container and
# are removed at teardown.
WORKDIR /root/engagement

# No daemon needed on the attacker box - you work inside it with `docker exec`.
CMD ["sleep", "infinity"]

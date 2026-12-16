# SEC-100 Module 20 — intentionally-weak endpoint for a LOCAL privesc puzzle.
#
# This image builds a tiny Linux "workstation" with one unprivileged user
# (labuser) and TWO classic, deliberately-planted local privilege-escalation
# paths that let that user reach root and read a root-only flag:
#
#   1. A sudo misconfiguration  (labuser may run awk as root, no password)
#   2. A SUID-root binary misconfiguration (a setuid-root copy of `find`)
#
# It is a self-contained puzzle: no ports are published, nothing outside your
# own machine is touched. Use it ONLY on a host you own. See README.md.
#
# Pinned base image for reproducibility. First build needs internet to apt.
FROM debian:12.8-slim

# Tools the lab needs: sudo (vector 1), findutils (vector 2 + enumeration),
# gawk (provides awk for vector 1), procps/iproute2 (enumeration), nano (an
# editor to practise with), ca-certificates. --no-install-recommends keeps it small.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      sudo findutils gawk procps iproute2 nano \
 && rm -rf /var/lib/apt/lists/*

# --- Unprivileged user with a deliberately WEAK password (awareness only) ----
# This simulates a foothold you might have gained via a weak/default credential
# or an exploited service. In the lab you simply `exec` in as this user.
RUN useradd -m -s /bin/bash labuser \
 && echo 'labuser:Password123' | chpasswd

# --- Planted flags -----------------------------------------------------------
# user_flag: confirms you have a foothold as labuser.
# /root/flag.txt: the ESCALATION goal — mode 600, owned by root, so labuser
# cannot read it until privileges are escalated.
RUN printf 'SEC100{foothold-as-labuser}\n' > /home/labuser/user_flag.txt \
 && chown labuser:labuser /home/labuser/user_flag.txt \
 && chmod 644 /home/labuser/user_flag.txt
RUN printf 'SEC100{root-flag-privesc-complete}\n' > /root/flag.txt \
 && chown root:root /root/flag.txt \
 && chmod 600 /root/flag.txt

# --- Vector 1: sudo misconfiguration -----------------------------------------
# labuser may run /usr/bin/awk as root with NO password. awk can spawn a shell,
# so this one rule is enough to become root (see GTFOBins: awk).
RUN echo 'labuser ALL=(root) NOPASSWD: /usr/bin/awk' > /etc/sudoers.d/labuser \
 && chmod 440 /etc/sudoers.d/labuser

# --- Vector 2: SUID-root binary misconfiguration -----------------------------
# A "backup helper" is really a setuid-root copy of `find`. Because `find` can
# run arbitrary commands via -exec, and the SUID bit makes it run as root, this
# is a second independent path to root (see GTFOBins: find).
RUN cp /usr/bin/find /usr/local/bin/backup-helper \
 && chown root:root /usr/local/bin/backup-helper \
 && chmod 4755 /usr/local/bin/backup-helper

# Drop to the unprivileged user; `docker compose exec` will land here as labuser.
USER labuser
WORKDIR /home/labuser
CMD ["sleep", "infinity"]

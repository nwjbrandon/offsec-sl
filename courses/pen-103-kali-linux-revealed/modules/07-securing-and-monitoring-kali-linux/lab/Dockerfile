# PEN-103 Module 07 - Securing and Monitoring Kali Linux lab image.
#
# Built on the official Kali rolling image. This module is about services,
# firewalls, authentication and the systemd journal, so the container must run
# a real init system: we install systemd and start it as PID 1 (/sbin/init),
# exactly as Module 05 did. That makes systemctl, journalctl, ufw and fail2ban
# behave as they do on a real Kali install, which is the whole point.
#
# Image tag is PINNED to the official rolling image. kali-rolling moves over
# time; for a fully reproducible build, pin the digest (see lab/README.md
# "Reproducibility / pinning").
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

# Everything the exercises need, and nothing else.
#   systemd/dbus      - real init so services + journal work
#   openssh-server    - the service we harden (Ex 2) and brute-force (Ex 7)
#   ufw / iptables / nftables - the firewall (Ex 3) and its underlying rules
#   fail2ban          - automated intrusion response (Ex 7)
#   auditd            - kernel audit (Ex 6; may be limited in containers)
#   aide              - file-integrity baseline (Ex 7 capstone)
#   libpam-pwquality  - password strength enforcement (Ex 4)
#   python3           - runs the seeded "unnecessary" web service (Ex 1)
#   sudo/passwd, iproute2, procps, less, nano - everyday tooling
RUN apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus dbus-user-session \
        openssh-server openssh-client \
        ufw iptables nftables \
        fail2ban \
        auditd \
        aide aide-common \
        libpam-pwquality \
        python3 \
        sudo passwd login \
        iproute2 iputils-ping procps \
        rsyslog less nano grep \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Kali ships services disabled; we control exactly what boots so the lab has a
# known starting state. SSH stays disabled until Exercise 2 (you enable it when
# you harden it). ufw/fail2ban/auditd stay off until their exercises.
RUN systemctl disable ssh 2>/dev/null || true; \
    systemctl disable ufw 2>/dev/null || true; \
    systemctl disable fail2ban 2>/dev/null || true; \
    systemctl disable auditd 2>/dev/null || true

# Seed an "unnecessary" network service for Exercise 1 (attack-surface
# minimization): a trivial Python web server on port 8000, enabled at boot.
# You will find it listening, decide it is not needed, and disable it.
RUN printf '%s\n' \
    '[Unit]' \
    'Description=Lab stray web service (unnecessary; disable me in Exercise 1)' \
    'After=network.target' \
    '' \
    '[Service]' \
    'ExecStart=/usr/bin/python3 -m http.server 8000 --bind 0.0.0.0' \
    'Restart=on-failure' \
    '' \
    '[Install]' \
    'WantedBy=multi-user.target' \
    > /etc/systemd/system/lab-webish.service \
    && systemctl enable lab-webish.service

# A local user account for the authentication, locking and monitoring exercises.
# Password is intentionally simple for the lab; the point is to HARDEN it.
RUN useradd -m -s /bin/bash -c "Security Analyst" analyst \
    && echo 'analyst:analyst123' | chpasswd \
    && usermod -aG sudo analyst

# Pointless / noisy units inside a container - mask them so boot is clean.
RUN systemctl mask \
        systemd-networkd-wait-online.service \
        NetworkManager-wait-online.service \
        systemd-udevd.service \
        systemd-udev-trigger.service 2>/dev/null || true

# systemd expects this stop signal for a clean shutdown.
STOPSIGNAL SIGRTMIN+3

CMD ["/sbin/init"]

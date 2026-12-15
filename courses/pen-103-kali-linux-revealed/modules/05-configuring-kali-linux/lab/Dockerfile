# PEN-103 Module 05 - Configuring Kali Linux lab image.
#
# Built on the official Kali rolling image. Unlike the Module 03 lab (which just
# ran `sleep infinity`), this module is about *configuration* - services,
# NetworkManager, timezones - so the container must run a real init system.
# We therefore install systemd and start it as PID 1 (/sbin/init). That makes
# `systemctl`, `nmcli`, `timedatectl` and friends behave exactly as they do on a
# real Kali install, which is the whole point of the module.
#
# Image tag is PINNED to the official rolling image. kali-rolling moves over
# time; for a fully reproducible build, pin the digest (see lab/README.md
# "Reproducibility / pinning").
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

# Everything the exercises need, and nothing else.
RUN apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus dbus-user-session \
        network-manager \
        openssh-server \
        sudo passwd \
        locales tzdata keyboard-configuration console-setup \
        iproute2 iputils-ping procps \
        zsh nano less \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Kali ships services disabled; keep SSH disabled so enabling it is an exercise.
RUN systemctl disable ssh 2>/dev/null || true

# Pointless / noisy units inside a container - mask them so boot is clean.
RUN systemctl mask \
        systemd-networkd-wait-online.service \
        NetworkManager-wait-online.service \
        systemd-udevd.service \
        systemd-udev-trigger.service 2>/dev/null || true

# Let NetworkManager manage our lab (dummy) interfaces but leave Docker's eth0
# alone, so we never fight Docker over the container's real network.
RUN mkdir -p /etc/NetworkManager/conf.d \
    && printf '[keyfile]\nunmanaged-devices=interface-name:eth0\n' \
        > /etc/NetworkManager/conf.d/10-unmanage-eth0.conf

# systemd expects this stop signal for a clean shutdown.
STOPSIGNAL SIGRTMIN+3

CMD ["/sbin/init"]

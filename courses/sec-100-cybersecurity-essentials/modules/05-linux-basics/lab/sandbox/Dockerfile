# SEC-100 Module 05 -- Linux Basics sandbox
#
# A small, self-contained Debian box the learner drives by hand. The build
# plants users, permissions, logs, a SUID binary, and several hidden "flag"
# strings. Everything is local to the container; nothing listens on the
# network. Pinned to a dated Debian 12 (bookworm) slim snapshot for
# reproducibility.
FROM debian:bookworm-20241202-slim

# Tools the exercises use. debian-slim omits ps/top/ip/ss, so install them.
#   procps     -> ps, top, kill, free
#   iproute2   -> ip, ss
#   util-linux -> runuser (drop privileges for the background service)
#   less, nano, vim-tiny, grep, sed, gawk, coreutils, curl, iputils-ping, tree
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        procps iproute2 util-linux \
        less nano vim-tiny \
        grep sed gawk coreutils \
        curl iputils-ping tree ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY setup.sh /root/setup.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /root/setup.sh /usr/local/bin/entrypoint.sh \
    && /root/setup.sh \
    && rm -f /root/setup.sh

# The sandbox simply stays up; learners attach with `docker compose exec`.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

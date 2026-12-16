# Lab node for PEN-300 Module 14 - Linux Lateral Movement.
# ONE image builds all three throwaway hosts you own (foothold, web-dmz relay, db-internal target).
# Because every container shares this image, the baked `deploy` keypair is IDENTICAL on all of them -
# that is the deliberate "key reuse" the module teaches. Nothing here is malicious: the keys are
# generated fresh into YOUR image, the loot is obviously fake, and both lab networks are `internal`.
#
# Pinned base: Debian 12 (bookworm) point release. Pin to a digest for strict reproducibility:
#   docker inspect --format '{{index .RepoDigests 0}}' debian:12.8-slim
FROM debian:12.8-slim

# Record the exact versions you test with (apt pins to the bookworm suite). OpenSSH is the subject;
# conntrack is present but only useful with CAP_NET_ADMIN (see content.md / Exercise 6).
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server openssh-client \
        iproute2 procps curl socat \
        conntrack \
        python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# --- the shared `deploy` account + ONE keypair, baked in => authorised on every host (key reuse) ---
RUN useradd -m -s /bin/bash deploy \
    && mkdir -p /home/deploy/.ssh \
    && ssh-keygen -t ed25519 -N '' -C 'deploy@lab' -f /home/deploy/.ssh/id_ed25519 \
    && cp /home/deploy/.ssh/id_ed25519.pub /home/deploy/.ssh/authorized_keys

# Planted trust that maps the estate (harvested on the foothold in Exercise 1).
# The ProxyJump line literally documents that db-internal sits behind web-dmz.
COPY configs/ssh_config /home/deploy/.ssh/config
RUN printf '# hosts this account has reached (recon; T1018)\n' > /home/deploy/.ssh/known_hosts \
    && printf 'ssh -i ~/.ssh/id_ed25519 deploy@172.28.0.20\nssh db-internal hostname\nscp report.csv deploy@web-dmz:/tmp/\n' \
        > /home/deploy/.bash_history \
    && chown -R deploy:deploy /home/deploy/.ssh /home/deploy/.bash_history \
    && chmod 700 /home/deploy/.ssh \
    && chmod 600 /home/deploy/.ssh/id_ed25519 /home/deploy/.ssh/authorized_keys /home/deploy/.ssh/config

# root may also log in with the same key (lets you demo key reuse to a second account).
RUN mkdir -p /root/.ssh && cp /home/deploy/.ssh/authorized_keys /root/.ssh/authorized_keys \
    && chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys

# hardened-ish sshd: pubkey only, VERBOSE logging (captures key fingerprints), forwarding allowed
# (so the pivot techniques work - and so the mitigation section has something to turn OFF).
COPY configs/sshd_config /etc/ssh/sshd_config

# fake crown-jewel loot, only meaningful on the db-internal target (served over HTTP for the -L/-D demos)
RUN mkdir -p /srv/loot /home/deploy/loot \
    && printf 'id,name,card,note\n1,NOTREAL Alice,4111-1111-1111-1111,FAKE\n2,NOTREAL Bob,4000-0000-0000-0002,FAKE\nFLAG,pen300-m14-lateral-movement,,LAB-ONLY\n' \
        | tee /srv/loot/customer-records.csv > /home/deploy/loot/customer-records.csv \
    && chown -R deploy:deploy /home/deploy/loot

# lab scripts available inside every node for convenience
COPY scripts/ /opt/lab/scripts/
COPY entrypoint.sh /opt/lab/entrypoint.sh
RUN chmod +x /opt/lab/scripts/*.sh /opt/lab/entrypoint.sh

WORKDIR /opt/lab
# ROLE (foothold|pivot|target) is set per-service in docker-compose.yml.
ENTRYPOINT ["/opt/lab/entrypoint.sh"]

# Local SSH target for the online password-attack exercise.
# A single synthetic user whose weak password lives in the lab wordlist.
# Pinned base image for reproducibility. Built once (needs network for apt).
FROM debian:12.8-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash operator \
 && echo 'operator:falcon99' | chpasswd

# Keep auth simple and predictable for the lab: password auth on, no root login.
RUN sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

COPY flag.txt /home/operator/flag.txt
RUN chown operator:operator /home/operator/flag.txt && chmod 600 /home/operator/flag.txt

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]

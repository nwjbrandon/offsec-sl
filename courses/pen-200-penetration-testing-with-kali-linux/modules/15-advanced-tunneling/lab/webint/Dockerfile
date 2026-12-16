# PEN-200 Module 15 - internal web host.
# Lives on the internal network (not routable from the dmz) and holds the
# INTERNAL flag on a plain HTTP service. It is ALSO dual-homed onto the backend
# network, so it is the only path to the deepest host - the capstone double pivot
# tunnels *through* this box.
FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server openssh-client curl ca-certificates \
        python3 iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Service account used for the second hop of the double pivot.
RUN useradd -m -s /bin/bash svc && echo 'svc:servicepass' | chpasswd \
    && mkdir -p /run/sshd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?AllowTcpForwarding.*/AllowTcpForwarding yes/' /etc/ssh/sshd_config \
    && ssh-keygen -A

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 22 80
CMD ["/usr/local/bin/entrypoint.sh"]

# Samba Active Directory Domain Controller for the PEN-200 M18 lab.
# Samba is GPLv3 and ships in the Ubuntu archive — no licensed Windows media required.
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# samba       - the AD DC daemon (includes the Kerberos KDC + file server)
# smbclient   - handy for in-container checks
# ldb-tools   - ldbmodify, used to flip userAccountControl for AS-REP roasting
# krb5-config - resolved non-interactively via the env vars below
RUN echo "krb5-config krb5-config/default_realm string CORP.LOCAL" | debconf-set-selections \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      samba=2:4.15.13* \
      smbclient \
      ldb-tools \
      winbind \
      ca-certificates \
      procps \
      iproute2 \
 && rm -rf /var/lib/apt/lists/*

COPY provision.sh /usr/local/sbin/provision.sh
RUN chmod +x /usr/local/sbin/provision.sh

EXPOSE 53/tcp 53/udp 88/tcp 88/udp 135/tcp 139/tcp 389/tcp 389/udp 445/tcp 464/tcp 636/tcp 3268/tcp 3269/tcp

# Provision once, then run the AD DC in the foreground.
ENTRYPOINT ["/usr/local/sbin/provision.sh"]

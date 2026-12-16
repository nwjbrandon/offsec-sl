# Attacker box: Kali rolling with the AD auth toolkit preinstalled.
# Kali rolling is a moving target by design; if a package name changes, see the
# lab README "Troubleshooting" note. Rebuild with: docker compose build attacker
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3-impacket \
      netexec \
      hashcat \
      john \
      krb5-user \
      smbclient \
      ldap-utils \
      dnsutils \
      iputils-ping \
      ntpdate \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Point Kerberos at the lab realm so `-k` tooling works out of the box.
RUN printf '%s\n' \
  '[libdefaults]' \
  '    default_realm = CORP.LOCAL' \
  '    dns_lookup_realm = false' \
  '    dns_lookup_kdc = false' \
  '    rdns = false' \
  '[realms]' \
  '    CORP.LOCAL = {' \
  '        kdc = dc.corp.local' \
  '        admin_server = dc.corp.local' \
  '    }' \
  '[domain_realm]' \
  '    .corp.local = CORP.LOCAL' \
  '    corp.local = CORP.LOCAL' \
  > /etc/krb5.conf

WORKDIR /root

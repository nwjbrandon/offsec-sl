# PEN-200 Module 03 - purpose-built enumeration target.
# A single box running four classic, enumerable services so the learner can
# practise nmap + protocol enumeration against ONE host. Everything is local
# and intentionally over-shares; it is a training target, not a hardened box.
#
# Date-pinned base for reproducibility.
FROM debian:bookworm-20241202-slim

ENV DEBIAN_FRONTEND=noninteractive

# apache2  -> http (tcp/80)
# samba    -> smb  (tcp/139,445)
# snmpd    -> snmp (udp/161)
# python3  -> our tiny SMTP responder (tcp/25)
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      apache2 \
      samba samba-common-bin smbclient \
      snmpd snmp \
      python3 \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# --- Web content (static, with a deliberately exposed "internal" area) -------
COPY web/ /var/www/html/

# --- SMB: an anonymous-readable "public" share + some local users to enumerate
COPY smb.conf /etc/samba/smb.conf
RUN mkdir -p /srv/smb/public
COPY share/ /srv/smb/public/
# Create local users that show up in SMB user enumeration. Passwords are
# throwaway lab values; these accounts have no shell and own nothing sensitive.
RUN for u in pnatarajan mfeldt dobrien svc-backup; do \
      useradd -M -s /usr/sbin/nologin "$u" 2>/dev/null || true; \
    done \
 && (echo -e 'Offsec-Lab-1!\nOffsec-Lab-1!' | smbpasswd -s -a pnatarajan) \
 && (echo -e 'Offsec-Lab-1!\nOffsec-Lab-1!' | smbpasswd -s -a svc-backup)

# --- SNMP: read-only "public" community, flag planted in sysLocation ---------
COPY snmpd.conf /etc/snmp/snmpd.conf

# --- SMTP: our controlled responder (banner + VRFY/EXPN) ---------------------
COPY smtp_responder.py /opt/smtp_responder.py

COPY start.sh /start.sh
RUN chmod +x /start.sh

EXPOSE 25 80 139 445 161/udp
CMD ["/start.sh"]

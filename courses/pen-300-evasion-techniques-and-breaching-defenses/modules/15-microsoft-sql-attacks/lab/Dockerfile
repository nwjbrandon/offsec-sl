# PEN-300 Module 15 - client / attacker box.
# Ships sqlcmd (mssql-tools18) and Impacket's mssqlclient.py so the learner can authenticate,
# run T-SQL, impersonate, traverse linked servers and toggle xp_cmdshell against instances THEY own.
#
# PINNED: debian:12.8-slim base; Impacket pinned to 0.12.0. mssql-tools18 + msodbcsql18 come from
# Microsoft's apt repo (version resolved at build time - record what `sqlcmd -?` prints). nmap is
# included for the discovery exercise. Build needs internet once; after that the lab runs locally.
FROM debian:12.8-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV ACCEPT_EULA=Y

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl gnupg ca-certificates apt-transport-https \
        python3 python3-pip python3-venv \
        nmap iproute2 \
    && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc \
         | gpg --dearmor -o /usr/share/keyrings/microsoft-prod.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/microsoft-prod.gpg] https://packages.microsoft.com/debian/12/prod bookworm main" \
         > /etc/apt/sources.list.d/mssql-release.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends msodbcsql18 mssql-tools18 \
    && pip3 install --break-system-packages --no-cache-dir impacket==0.12.0 \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# put sqlcmd and the impacket example scripts on PATH
ENV PATH="/opt/mssql-tools18/bin:${PATH}"

WORKDIR /opt/lab
CMD ["/bin/bash"]

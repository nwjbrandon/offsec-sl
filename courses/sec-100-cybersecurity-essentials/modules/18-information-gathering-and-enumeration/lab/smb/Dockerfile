# SMB target for the SEC-100 Module 18 lab: an anonymous, world-readable share.
# Pinned base for reproducibility.
FROM debian:12.8-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends samba \
    && rm -rf /var/lib/apt/lists/*

# Share content (the planted flag lives here).
RUN mkdir -p /srv/public
COPY smb.conf /etc/samba/smb.conf
COPY share/ /srv/public/
RUN chmod -R a+rX /srv/public

EXPOSE 139 445

# Run smbd in the foreground; samba's nmbd is not needed for direct TCP/445.
CMD ["smbd", "--foreground", "--no-process-group", "--debug-stdout"]

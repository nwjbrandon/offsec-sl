# PEN-200 Module 15 - backend (deep host).
# Attached ONLY to the backend network. Nothing on the dmz or the internal net
# can reach it directly - the only route is through webint, which means the
# capstone requires a *double* pivot (Kali -> pivot -> webint -> backend).
FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 80
CMD ["/usr/local/bin/entrypoint.sh"]

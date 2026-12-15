# PEN-200 Module 05 - custom web target "Acme Widgets portal".
#
# A small, deliberately leaky PHP/Apache app that carries the lab flags. Built
# FROM a DATE-PINNED Debian base so rebuilds are reproducible. It is intended
# ONLY for this local lab: it discloses its stack, trusts a client-supplied
# role, lists hidden paths in robots.txt, and hides an unlinked directory.
FROM debian:bookworm-20241202-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        apache2 php libapache2-mod-php ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Enable headers module (for the custom fingerprint header) and our config.
RUN a2enmod headers >/dev/null

# Deliberately verbose server banner, so fingerprinting has something to find.
COPY flag.conf /etc/apache2/conf-enabled/flag.conf

# The application itself.
COPY web/ /var/www/html/

EXPOSE 80
CMD ["apache2ctl", "-D", "FOREGROUND"]

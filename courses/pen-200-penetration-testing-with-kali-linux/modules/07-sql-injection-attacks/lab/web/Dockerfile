# PEN-200 Module 07 - custom vulnerable web target "Acme Store".
#
# Built FROM a date-pinned PHP+Apache base so rebuilds are reproducible. It is
# intended ONLY for this local lab: every page concatenates user input into SQL
# and shows database errors on screen. Do not deploy this anywhere reachable.
FROM php:8.2.26-apache-bookworm

# mysqli for the MySQL pages, pdo_pgsql for the PostgreSQL report page.
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpq-dev && \
    docker-php-ext-install mysqli pdo_pgsql && \
    rm -rf /var/lib/apt/lists/*

# The application.
COPY src/ /var/www/html/

# The RCE flag lives on THIS (web) container's filesystem, outside the docroot.
# A webshell written via INTO OUTFILE lets you run `cat /flag.txt` to read it.
COPY flag.txt /flag.txt

# The shared OUTFILE drop directory. Made world-writable so that MySQL (running
# as a different OS user in the db container, sharing this volume) can write a
# PHP webshell here that Apache will then serve. The named volume inherits these
# permissions on first creation; the entrypoint re-applies them to be safe.
RUN mkdir -p /var/www/html/uploads && chmod 0777 /var/www/html/uploads

COPY docker-entrypoint.sh /usr/local/bin/lab-entrypoint
RUN chmod +x /usr/local/bin/lab-entrypoint

EXPOSE 80
ENTRYPOINT ["/usr/local/bin/lab-entrypoint"]
CMD ["apache2-foreground"]

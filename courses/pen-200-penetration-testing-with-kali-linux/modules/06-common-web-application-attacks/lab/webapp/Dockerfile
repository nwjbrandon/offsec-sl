# PEN-200 Module 06 - custom web target "Acme Support portal".
#
# A small, deliberately vulnerable PHP/Apache app that carries the lab flags.
# Built FROM a DATE-PINNED Debian base so rebuilds are reproducible. It is
# intended ONLY for this local lab. On purpose it:
#   - serves files by concatenating user input into a path   (directory traversal)
#   - include()s a user-supplied path / URL                  (LFI + RFI)
#   - trusts the client-supplied Content-Type on upload      (web shell upload)
#   - passes a parameter to a shell command                  (command injection)
# None of this is how you build a real app. See content.md "Detection and
# mitigation" for how each of these is fixed.
FROM debian:bookworm-20241202-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        apache2 php libapache2-mod-php ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Lab-only PHP settings: enable the URL wrappers so RFI is demonstrable, and
# show errors so learners can read the sink's failure messages. NEVER do this
# in production - allow_url_include=Off is the secure default.
COPY php-lab.ini /etc/php/8.2/apache2/conf.d/99-lab.ini

# Let the web user read the Apache access log, so the LFI -> RCE log-poisoning
# exercise works locally (by default the log is root:adm 0640). This is a
# deliberate lab weakening.
RUN usermod -aG adm www-data

# Protected secrets OUTSIDE the web root. They are never served by HTTP - the
# only way to reach them is through one of the vulnerabilities. World-readable
# so the www-data process can read them once you reach the right sink.
RUN mkdir -p /opt/secrets && \
    printf 'FLAG-TRAVERSAL-a1b2c3d4\n' > /opt/secrets/traversal.flag && \
    printf 'FLAG-RFI-9a8b7c6d\n'       > /opt/secrets/rfi.flag && \
    printf 'FLAG-UPLOAD-3c4d5e6f\n'    > /opt/secrets/upload.flag && \
    printf 'FLAG-CMDI-2b3c4d5e\n'      > /opt/secrets/cmdi.flag && \
    chmod 644 /opt/secrets/*.flag

# The application itself.
COPY web/ /var/www/html/

# The uploads directory must be writable by the web server so the upload
# exercise can drop a web shell there.
RUN chown -R www-data:www-data /var/www/html/uploads && \
    chmod 0777 /var/www/html/uploads

EXPOSE 80
CMD ["apache2ctl", "-D", "FOREGROUND"]

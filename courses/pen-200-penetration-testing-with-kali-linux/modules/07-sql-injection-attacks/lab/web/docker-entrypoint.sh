#!/usr/bin/env bash
# Make the shared OUTFILE drop directory writable by the MySQL container's user
# AFTER the named volume is mounted (a fresh volume can reset the mode), then
# hand off to the stock PHP/Apache entrypoint.
set -e
chmod 0777 /var/www/html/uploads 2>/dev/null || true
exec docker-php-entrypoint "$@"

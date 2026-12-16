#!/bin/bash
# Starts the background health-check service as the svc-backup user, then
# keeps the container alive so learners can attach with `docker compose exec`.
set -e

# Launch the idle "service" as an unprivileged account. Its token is passed as
# a command-line argument on purpose (Exercise 5 / process inspection).
runuser -u svc-backup -- /usr/local/bin/healthcheck &

echo "Sandbox ready. Attach with:"
echo "  docker compose exec --user analyst sandbox bash"

# PID 1 blocks here forever (until the container is stopped).
exec tail -f /dev/null

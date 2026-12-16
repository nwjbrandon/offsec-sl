# WEB-200 Module 11 — the learner-controlled listener container.
# It does nothing on its own: you exec into it to run an nc listener (to catch a
# reverse shell) or a Python HTTP server (to catch out-of-band callbacks). It
# sits on the same private Docker network as the vulnerable app and is reachable
# from it as the hostname "listener". Nothing here is exposed off this machine.
FROM alpine:3.20

RUN apk add --no-cache bash python3 netcat-openbsd coreutils

# Stay alive so you can `docker compose exec listener ...` into it.
CMD ["sleep", "infinity"]

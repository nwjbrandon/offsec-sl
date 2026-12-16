# WEB-200 Module 11 — Command Injection lab: the vulnerable "NetDiag" web app.
# Pinned base image for reproducibility.
FROM python:3.12.7-alpine3.20

# Tools the diagnostic app (and your injected payloads) rely on, so behaviour is
# predictable across hosts: a real shell, ping/nslookup, curl and nc for
# callbacks, and coreutils for GNU base64/sleep. Package versions are pinned to
# the alpine3.20 branch by the base-image tag above; we do not pin exact apk
# patch versions because the branch rolls them forward (an exact pin would break
# the build once a package is superseded).
RUN apk add --no-cache \
      bash \
      curl \
      coreutils \
      bind-tools \
      iputils \
      netcat-openbsd

# Pinned Python dependencies.
RUN pip install --no-cache-dir flask==3.0.3 werkzeug==3.0.4

# Plant the four lab markers OUTSIDE the web root. The application never reads
# or links to these; reaching them is the measurable objective of each exercise.
RUN mkdir -p /opt/netdiag \
 && printf 'CMDI-LAB{in_band_c0mmand_exec}\n'  > /opt/netdiag/flag.txt \
 && printf 'CMDI-LAB{blind_00b_exf1l}\n'       > /opt/netdiag/blind_secret.txt \
 && printf 'CMDI-LAB{filter_byp4ss_ifs}\n'     > /opt/netdiag/filtered.txt \
 && printf 'CMDI-LAB{interactive_f00thold}\n'  > /opt/netdiag/shell_flag.txt

WORKDIR /app
COPY app/ /app/

# Least-privilege-ish: run the service as a non-root user, and make the markers
# readable only by that user (reading them still requires executing code AS the
# web process — i.e. succeeding at the injection).
RUN adduser -D -H web \
 && chown -R web:web /opt/netdiag \
 && chmod 0640 /opt/netdiag/*.txt
USER web

EXPOSE 8000
CMD ["python", "app.py"]

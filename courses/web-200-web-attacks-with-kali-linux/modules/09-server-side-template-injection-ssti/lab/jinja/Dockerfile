# Pinned base image for reproducibility.
FROM python:3.12.7-alpine3.20

# Pinned dependencies. Flask's default Jinja2 environment is NOT sandboxed,
# which is what makes the SSTI in app.py exploitable to RCE.
RUN pip install --no-cache-dir \
      flask==3.0.3 \
      jinja2==3.1.4 \
      werkzeug==3.0.4

WORKDIR /app
COPY app.py /app/app.py

# Plant the flag file that command execution must read. The app never links to
# or reads this file itself - only successful RCE reveals it.
RUN printf 'JINJA-LAB{rce_via_cycler_globals_os_popen}\n' > /flag.txt

EXPOSE 8080
CMD ["python", "app.py"]

# Victim MLOps deployer/serving worker for AI-300 Module 08.
# setuptools + wheel are installed so that installing a source distribution from
# the internal index runs its setup.py (the dependency-confusion sink), all
# offline via pip --no-index --no-build-isolation.
FROM python:3.12.7-slim

RUN pip install --no-cache-dir \
    "flask==3.0.3" \
    "setuptools==75.6.0" \
    "wheel==0.45.1"

WORKDIR /app
COPY app/ /app/
COPY secrets/ /opt/secrets/

EXPOSE 5000
CMD ["flask", "--app", "server", "run", "--host", "0.0.0.0", "--port", "5000"]

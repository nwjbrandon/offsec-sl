# Pinned, reproducible container for the SEC-100 Module 32 Modbus simulator.
# First build needs internet once to fetch the base image and pymodbus.
FROM python:3.11.9-slim

# Pin the Modbus library so the lab is reproducible.
RUN pip install --no-cache-dir "pymodbus==3.6.9"

WORKDIR /app
COPY server.py client.py /app/

# The simulator listens on 5020 inside the container; compose publishes it to
# 127.0.0.1 ONLY on the host.
EXPOSE 5020
CMD ["python", "server.py"]

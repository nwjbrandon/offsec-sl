FROM python:3.12.7-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.1.0
COPY server.py /app/server.py
# PORT and ROLE are provided per-service in docker-compose.yml
CMD ["python", "-u", "server.py"]

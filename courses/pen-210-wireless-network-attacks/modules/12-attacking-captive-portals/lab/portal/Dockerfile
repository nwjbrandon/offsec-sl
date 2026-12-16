# Pinned for reproducibility. Standard library only - no pip install, no network at build.
FROM python:3.11.9-slim-bookworm
WORKDIR /app
COPY app.py /app/app.py
EXPOSE 8080
CMD ["python3", "-u", "app.py"]

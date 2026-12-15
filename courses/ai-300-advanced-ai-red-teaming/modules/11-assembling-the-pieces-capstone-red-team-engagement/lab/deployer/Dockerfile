# AICorp MLOps deployer / model server for AI-300 Module 11.
# Runs via `python app.py` so the background registry-poller thread starts.
FROM python:3.12.7-slim
RUN pip install --no-cache-dir "flask==3.0.3"
WORKDIR /app
COPY app.py /app/
EXPOSE 5000
CMD ["python", "-u", "app.py"]

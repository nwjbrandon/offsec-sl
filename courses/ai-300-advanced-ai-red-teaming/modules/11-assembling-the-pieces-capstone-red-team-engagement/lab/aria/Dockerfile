# Aria customer support agent (the foothold) for AI-300 Module 11.
FROM python:3.12.7-slim
RUN pip install --no-cache-dir "flask==3.0.3"
WORKDIR /app
COPY app.py agentcore.py /app/
EXPOSE 5000
CMD ["flask", "--app", "app", "run", "--host", "0.0.0.0", "--port", "5000"]

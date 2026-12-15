FROM python:3.12.7-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.1.0
COPY app.py /app/app.py
EXPOSE 8001
CMD ["python", "-u", "app.py"]

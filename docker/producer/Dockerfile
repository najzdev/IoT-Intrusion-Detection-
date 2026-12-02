FROM python:3.12-slim

RUN pip install --no-cache-dir confluent-kafka==2.6.1

ENV PYTHONPATH=/app/src:/app PYTHONUNBUFFERED=1 TZ=UTC
WORKDIR /app
COPY src /app/src
COPY producer /app/producer

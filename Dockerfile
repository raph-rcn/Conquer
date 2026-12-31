FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml /app/
COPY src /app/src
COPY migrations /app/migrations
RUN python -m pip install --no-cache-dir . && \
    useradd --system --create-home --uid 10001 harness && \
    mkdir -p /data/artifacts && chown -R harness:harness /data

USER harness
ENTRYPOINT ["swarm-harness"]

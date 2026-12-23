# syntax=docker/dockerfile:1
FROM python:3.13-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /venv \
 && grep -v '^pytest' requirements.txt > runtime.txt \
 && /venv/bin/pip install --no-cache-dir -r runtime.txt

FROM python:3.13-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory /repo \
 && useradd --create-home --uid 10001 guard
COPY --from=builder /venv /venv
COPY src /app/src
ENV PATH="/venv/bin:$PATH" PYTHONPATH=/app PYTHONUNBUFFERED=1
WORKDIR /repo
USER guard
ENTRYPOINT ["python", "-m", "src.main"]

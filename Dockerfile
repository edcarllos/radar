FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MALLOC_ARENA_MAX=2 RADAR_DADOS=/data

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates gpgv \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin radar

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --no-compile --require-hashes -r requirements.txt \
 && python -c "import sqlite3; sqlite3.connect(':memory:').execute('create virtual table t using fts5(x)')" \
 && python -c "from compression import zstd; import ijson; print('ijson', ijson.backend)"

COPY radar ./radar
ARG RADAR_BUILD=dev
ENV RADAR_BUILD=$RADAR_BUILD
USER 10001
EXPOSE 8080

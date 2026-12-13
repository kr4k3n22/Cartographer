# syntax=docker/dockerfile:1
# AI relay (Compose profile "ai"): forwards Cartographer's requests to an OpenAI-compatible
# endpoint the operator allowed. Standard-library Python, no dependencies, no credentials besides
# the optional provider API key the operator passes in (ADR 0015).
FROM python:3.13.18-slim-trixie
RUN groupadd --system --gid 10001 cartographer \
 && useradd --system --uid 10001 --gid cartographer --no-create-home --shell /usr/sbin/nologin cartographer
WORKDIR /app
COPY server.py ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8300
CMD ["python3", "/app/server.py"]

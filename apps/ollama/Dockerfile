# syntax=docker/dockerfile:1
# Optional local model server (Compose profile "ollama"). The upstream Ollama image (MIT) runs
# as root; this adds a non-root user and a model folder it owns, so the named volume mounted at
# /models is writable without root. Nothing else changes.
ARG OLLAMA_VERSION=0.40.22
FROM ollama/ollama:${OLLAMA_VERSION}
RUN groupadd --system --gid 10001 ollama \
 && useradd --system --uid 10001 --gid ollama --no-create-home --shell /usr/sbin/nologin ollama \
 && install -d -o 10001 -g 10001 -m 0750 /models
ENV OLLAMA_MODELS=/models HOME=/tmp OLLAMA_HOST=0.0.0.0:11434
USER 10001:10001

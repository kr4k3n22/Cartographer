# syntax=docker/dockerfile:1
# Opt-in scanner for authorized active discovery (Compose profile "discovery").
#
# This image is built locally by the operator and never published by the project: Nmap is
# installed here from the distribution's own package (Nmap Public Source License), so the
# project does not redistribute it. The wrapper is standard-library Python.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nmap python3 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 cartographer \
 && useradd --system --uid 10001 --gid cartographer --no-create-home --shell /usr/sbin/nologin cartographer
WORKDIR /app
COPY server.py ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8200
CMD ["python3", "/app/server.py"]

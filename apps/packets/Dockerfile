# syntax=docker/dockerfile:1
# Packet analyzer: unmodified Zeek (BSD-3-Clause) plus a small standard-library HTTP wrapper.
# Holds no database credentials; reads evidence from a read-only volume.
FROM zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366
RUN groupadd --system --gid 10001 cartographer \
 && useradd --system --uid 10001 --gid cartographer --no-create-home --shell /usr/sbin/nologin cartographer \
 && mkdir -p /scratch && chown 10001:10001 /scratch
WORKDIR /app
COPY server.py tcp-syn.zeek ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8100
ENTRYPOINT []
CMD ["python3", "/app/server.py"]

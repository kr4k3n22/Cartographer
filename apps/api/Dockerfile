# syntax=docker/dockerfile:1
# Backend image: runs the API, the worker and migrations depending on the command.
FROM python:3.13.18-slim-trixie AS build
# Builds behind a TLS-inspecting proxy can pass its CA as the optional build secret "build_ca".
# Nothing from it ends up in the image.
ARG UV_VERSION=0.13.15
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -f /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; \
    pip install --no-cache-dir "uv==${UV_VERSION}"
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -f /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca; fi; \
    uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -f /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca; fi; \
    uv sync --locked --no-dev --no-editable

FROM python:3.13.18-slim-trixie
RUN groupadd --system --gid 10001 cartographer \
 && useradd --system --uid 10001 --gid cartographer --no-create-home --shell /usr/sbin/nologin cartographer \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/cartographer/evidence
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY alembic.ini ./
COPY migrations ./migrations
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "cartographer.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]

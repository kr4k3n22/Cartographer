"""Exit 0 if this worker answers a broadcast ping, 1 otherwise. Used by the Compose health check."""

import socket
import sys

from cartographer.worker.app import celery_app


def main() -> int:
    destination = [f"celery@{socket.gethostname()}"]
    replies = celery_app.control.ping(destination=destination, timeout=3.0)
    return 0 if replies else 1


if __name__ == "__main__":
    sys.exit(main())

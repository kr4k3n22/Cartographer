"""Connection checks for the job queue."""

import redis

from cartographer.core.settings import get_settings


def check_queue() -> None:
    """Raise if the queue service does not answer PING."""
    settings = get_settings()
    client = redis.Redis.from_url(
        str(settings.queue_url),
        socket_connect_timeout=settings.dependency_timeout,
        socket_timeout=settings.dependency_timeout,
    )
    try:
        client.ping()
    finally:
        client.close()

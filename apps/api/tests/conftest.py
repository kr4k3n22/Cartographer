import os

os.environ.setdefault("CARTOGRAPH_ENVIRONMENT", "test")
os.environ.setdefault(
    "CARTOGRAPH_DATABASE_URL", "postgresql://cartograph:unused@127.0.0.1:1/cartograph"
)
os.environ.setdefault("CARTOGRAPH_QUEUE_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("CARTOGRAPH_DEPENDENCY_TIMEOUT", "0.5")

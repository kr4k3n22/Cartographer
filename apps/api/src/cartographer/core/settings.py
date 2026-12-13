"""Runtime configuration, read from environment variables prefixed with CARTOGRAPHER_."""

from functools import lru_cache

from pydantic import Field, PostgresDsn, RedisDsn
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CARTOGRAPHER_", extra="ignore")

    environment: str = Field(default="production", pattern="^(production|development|test)$")
    database_url: PostgresDsn
    queue_url: RedisDsn
    # Seconds a readiness probe waits on each dependency before reporting it unavailable.
    dependency_timeout: float = Field(default=2.0, gt=0, le=30)
    # Online integrations stay off unless an administrator turns them on.
    allow_outbound_integrations: bool = False
    # Set true when the UI is served over HTTPS (behind a TLS reverse proxy).
    cookie_secure: bool = False
    # Where uploaded evidence is stored, one file per SHA-256. Mounted as a volume in Compose.
    evidence_dir: str = "/var/lib/cartographer/evidence"
    # Folder where the operator places ASN and country databases (MMDB, IPtoASN TSV, DB-IP CSV).
    # Mounted read-only; Cartographer never downloads into it.
    reference_dir: str = "/var/lib/cartographer/reference"
    # Largest single upload accepted, in bytes (default 1 GiB).
    max_upload_bytes: int = Field(default=1024**3, gt=0)
    # Largest batch a live ingest source may send in one request (the web proxy cuts at 10 MB).
    ingest_max_batch_bytes: int = Field(default=8 * 1024**2, gt=0, le=9 * 1024**2)
    # Packet analyzer (Zeek) service, started with the Compose profile "packets".
    packets_url: str = "http://cartographer-packets:8100"
    # Seconds the worker waits for the analyzer to finish one capture.
    packets_timeout: float = Field(default=3900, gt=0)


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment

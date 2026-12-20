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
    # Folder sources (ADR 0030): the host folder the operator mounts read-only here
    # (CARTOGRAPHER_LOG_FOLDER in Compose), how often it is scanned, how long a file must be
    # unchanged before it is read, the largest file read, and how many files one scan reads.
    log_folder_dir: str = "/var/lib/cartographer/logs"
    folder_scan_seconds: int = Field(default=60, ge=10, le=86400)
    folder_settle_seconds: int = Field(default=120, ge=0, le=86400)
    folder_max_file_bytes: int = Field(default=4 * 1024**3, gt=0)
    folder_max_files_per_scan: int = Field(default=200, gt=0, le=10_000)
    # Seconds between a Sysmon connection and the network sensor's record of it for the two to
    # be matched (ADR 0031).
    flow_match_seconds: float = Field(default=5.0, gt=0, le=120)
    # How often the worker checks for imports that following baselines have not read yet
    # (ADR 0035). Imports also trigger a check shortly after they finish.
    baseline_follow_seconds: int = Field(default=60, ge=10, le=86400)
    # Largest single upload accepted, in bytes (default 1 GiB).
    max_upload_bytes: int = Field(default=1024**3, gt=0)
    # Largest batch a live ingest source may send in one request (the web proxy cuts at 10 MB).
    ingest_max_batch_bytes: int = Field(default=8 * 1024**2, gt=0, le=9 * 1024**2)
    # Packet analyzer (Zeek) service, started with the Compose profile "packets".
    packets_url: str = "http://cartographer-packets:8100"
    # Seconds the worker waits for the analyzer to finish one capture.
    packets_timeout: float = Field(default=3900, gt=0)
    # Active discovery (ADR 0014). Off unless the operator turns it on and starts the scanner,
    # which they build themselves (Compose profile "discovery").
    discovery_enabled: bool = False
    scanner_url: str = "http://cartographer-scanner:8200"
    # Seconds the worker waits for one scan. The scanner stops Nmap at its own limit first.
    scanner_timeout: float = Field(default=7500, gt=0)
    # How the worker reaches the API to hand over a finished scan (backend network only).
    api_internal_url: str = "http://cartographer-api:8000"
    # Workspace-side caps; the scanner enforces its own as well.
    scan_max_addresses: int = Field(default=4096, gt=0, le=1_048_576)
    scan_max_rate: int = Field(default=300, gt=0, le=10_000)
    # AI features (ADR 0015). Off unless the operator turns them on and starts the AI relay
    # (Compose profile "ai"); an administrator then picks the provider in the app.
    ai_enabled: bool = False
    ai_relay_url: str = "http://cartographer-ai:8300"
    # Seconds the worker waits for one answer. Local models on a CPU can be slow.
    ai_timeout: float = Field(default=300, gt=0, le=1800)


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment

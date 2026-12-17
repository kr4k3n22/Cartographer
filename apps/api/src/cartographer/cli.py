"""Operator commands, run inside the backend container.

python -m cartographer.cli bootstrap          # print a setup token if no administrator exists
python -m cartographer.cli backup --db-size N # dump on stdin, backup tar on stdout (ADR 0028)
python -m cartographer.cli backup-verify      # backup tar on stdin; checks every file
python -m cartographer.cli restore-evidence   # backup tar on stdin; writes the evidence store

scripts/backup.sh and scripts/restore.sh run these with the database container's pg_dump and
pg_restore; use the scripts rather than these commands directly.
"""

import argparse
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.orm import Session

from cartographer.core import backup
from cartographer.core.bootstrap import issue_setup_token
from cartographer.core.db import get_owner_engine
from cartographer.core.settings import get_settings


def bootstrap() -> int:
    with Session(get_owner_engine()) as session, session.begin():
        token = issue_setup_token(session)
    if token is None:
        print("Administrator already exists; no setup token issued.")
    else:
        print("No administrator exists yet. Open the web UI, choose 'First-time setup' and enter")
        print(f"this one-time setup token (valid 24 hours): {token}")
        print("Rerun 'docker compose run --rm cartographer-migrate' to issue a new token.")
    return 0


def _say(message: str) -> None:
    print(message, file=sys.stderr)


def known_revisions(ini: str = "alembic.ini") -> set[str]:
    if not Path(ini).is_file():
        raise backup.BackupError(f"{ini} not found; run this from the backend image's /app.")
    script = ScriptDirectory.from_config(Config(ini))
    return {r.revision for r in script.walk_revisions()}


def run_backup(db_size: int) -> int:
    with get_owner_engine().connect() as conn:
        rev = backup.revision(conn)
        hashes = backup.evidence_hashes(conn)
    report = backup.write(
        sys.stdout.buffer,
        sys.stdin.buffer,
        db_size,
        Path(get_settings().evidence_dir),
        hashes,
        rev,
    )
    sys.stdout.buffer.flush()
    ev = report.manifest["evidence"]
    _say(f"Backup written: schema {rev}, {ev['files']} evidence files ({ev['bytes']} bytes).")
    for p in report.problems:
        _say(f"WARNING: {p}")
    return 0


def run_verify() -> int:
    report = backup.verify(sys.stdin.buffer, known_revisions())
    m = report.manifest
    print(
        f"Backup made {m.get('created_at')} by Cartographer {m.get('app_version')}, "
        f"schema {m.get('schema_revision')}, {m.get('evidence', {}).get('files')} evidence files."
    )
    for sha in m.get("evidence_missing", []) + m.get("evidence_damaged", []):
        print(f"Note: evidence {sha} was not in the backup (missing or damaged at backup time).")
    for p in report.problems:
        print(f"PROBLEM: {p}")
    print("Backup verified." if report.ok else "Backup failed verification.")
    return 0 if report.ok else 1


def run_restore_evidence() -> int:
    report = backup.restore_evidence(sys.stdin.buffer, Path(get_settings().evidence_dir))
    print(
        f"Evidence restored: {report.evidence_written} written, "
        f"{report.evidence_present} already present."
    )
    for p in report.problems:
        print(f"PROBLEM: {p}")
    return 0 if report.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cartographer")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("bootstrap", help="issue a first-run setup token if needed")
    b = sub.add_parser("backup", help="read a pg_dump from stdin, write a backup tar to stdout")
    b.add_argument("--db-size", type=int, required=True, help="size of the dump in bytes")
    sub.add_parser("backup-verify", help="check a backup tar read from stdin")
    sub.add_parser("restore-evidence", help="write evidence from a backup tar read from stdin")
    args = parser.parse_args(argv)
    try:
        if args.command == "bootstrap":
            return bootstrap()
        if args.command == "backup":
            if sys.stdout.isatty():
                _say("Refusing to write a backup to a terminal; redirect stdout to a file.")
                return 2
            return run_backup(args.db_size)
        if args.command == "backup-verify":
            return run_verify()
        if args.command == "restore-evidence":
            return run_restore_evidence()
    except (backup.BackupError, OSError) as e:
        _say(f"ERROR: {e}")
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())

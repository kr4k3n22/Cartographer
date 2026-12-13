"""Operator commands, run inside the backend container.

python -m cartographer.cli bootstrap   # print a setup token if no administrator exists
"""

import argparse
import sys

from sqlalchemy.orm import Session

from cartographer.core.bootstrap import issue_setup_token
from cartographer.core.db import get_owner_engine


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cartographer")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("bootstrap", help="issue a first-run setup token if needed")
    args = parser.parse_args(argv)
    if args.command == "bootstrap":
        return bootstrap()
    return 2


if __name__ == "__main__":
    sys.exit(main())

"""Fail if any installed Python or npm dependency uses a license outside the allowlist.

Copyleft dependencies are not linked into Cartographer without an ADR (see docs/decisions/0001).
Usage:
  python scripts/check_licenses.py python <pip-licenses JSON file>
  python scripts/check_licenses.py npm <apps/web directory>
"""

import json
import re
import sys
from pathlib import Path

ALLOWED = {
    "MIT", "MIT-0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Apache-2.0", "0BSD",
    "PSF-2.0", "Python-2.0", "Unlicense", "CC0-1.0", "BlueOak-1.0.0", "Zlib",
    "CC-BY-4.0",  # data files only (caniuse-lite)
    "MPL-2.0",  # file-level copyleft; allowed only for unmodified use
}
# Normalise free-text license names that packages report instead of SPDX ids.
ALIASES = {
    "MIT License": "MIT", "BSD License": "BSD-3-Clause", "BSD": "BSD-3-Clause",
    "Apache Software License": "Apache-2.0", "Apache 2.0": "Apache-2.0",
    "Apache License 2.0": "Apache-2.0", "Apache-2": "Apache-2.0", "ISC License (ISCL)": "ISC",
    "Python Software Foundation License": "PSF-2.0", "3-Clause BSD License": "BSD-3-Clause",
    "The Unlicense (Unlicense)": "Unlicense", "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
}
# Packages reviewed by hand, with the reason. Keep this list short.
# LGPL entries are used unmodified and loaded dynamically, so users can replace them;
# see docs/decisions/0002-queue-database-driver-and-weak-copyleft.md.
REVIEWED = {
    "psycopg": "LGPL-3.0, PostgreSQL driver imported as an unmodified Python package",
    "psycopg-binary": "LGPL-3.0, prebuilt C extension for psycopg, unmodified",
    "geist": "OFL-1.1, font files bundled unmodified and served by the web app; OFL allows this",
}
REVIEWED_PREFIXES = {
    "@img/sharp-": "LGPL-3.0 libvips, optional native image library loaded by Next.js, unmodified",
}


def acceptable(expression: str) -> bool:
    expression = ALIASES.get(expression.strip(), expression.strip()).strip("()")
    alternatives = re.split(r"\s+OR\s+|;\s*", expression)
    for alt in alternatives:
        parts = [ALIASES.get(p.strip(), p.strip()).strip("()") for p in re.split(r"\s+AND\s+", alt)]
        if all(p in ALLOWED for p in parts):
            return True
    return False


def python_packages(path: Path) -> list[tuple[str, str]]:
    return [(p["Name"], p["License"]) for p in json.loads(path.read_text())]


def npm_packages(web_dir: Path) -> list[tuple[str, str]]:
    lock = json.loads((web_dir / "package-lock.json").read_text())
    out = []
    for key, meta in lock.get("packages", {}).items():
        if not key:
            continue
        name = key.split("node_modules/")[-1]
        lic = meta.get("license")
        if lic is None:
            pkg = web_dir / key / "package.json"
            if pkg.exists():
                lic = json.loads(pkg.read_text()).get("license")
        out.append((name, lic if isinstance(lic, str) else "UNKNOWN"))
    return out


def main() -> int:
    kind, target = sys.argv[1], Path(sys.argv[2])
    packages = python_packages(target) if kind == "python" else npm_packages(target)
    bad = [
        (n, lic)
        for n, lic in packages
        if n not in REVIEWED
        and not any(n.startswith(p) for p in REVIEWED_PREFIXES)
        and not acceptable(lic)
    ]
    for name, lic in sorted(set(bad)):
        print(f"not allowed: {name} ({lic})")
    print(f"checked {len(packages)} {kind} packages, {len(set(bad))} not allowed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env bash
# Make an offline installation bundle (ADR 0028): every image the stack runs, saved with
# `docker save`, plus the compose file, docs and scripts, with SHA-256 sums for every file.
#
# Usage: scripts/offline-bundle.sh [--with-ai] [output-directory]      (default: ./dist)
#
# Run on a connected build machine after `docker compose build` (and, with --with-ai,
# `docker compose --profile ai --profile ollama build`). Third-party images are pulled if missing.
# The Nmap scanner image is never included (ADR 0001): its source is in the bundle and the
# operator builds it. Ollama models are not included either.
set -euo pipefail

with_ai=0
out=""
for arg in "$@"; do
  case "$arg" in
    --with-ai) with_ai=1 ;;
    -*) echo "Unknown option: $arg" >&2; exit 2 ;;
    *) out="$arg" ;;
  esac
done
out="$(realpath -m "${out:-./dist}")"
cd "$(dirname "$0")/.."

version="${CARTOGRAPHER_VERSION:-dev}"
# Compose needs these set to read the file; their values do not end up in the bundle.
cfg() {
  CARTOGRAPHER_VERSION="$version" CARTOGRAPHER_DB_PASSWORD=unused CARTOGRAPHER_QUEUE_PASSWORD=unused \
    COMPOSE_FILE=docker-compose.yml docker compose "$@"
}
profiles=()
[ "$with_ai" = 1 ] && profiles=(--profile ai --profile ollama)
images="$(cfg "${profiles[@]}" config --images | sort -u | grep -v '^cartographer-scanner:' || true)"
[ -n "$images" ] || { echo "No images found in docker-compose.yml." >&2; exit 1; }

for image in $images; do
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    case "$image" in
      cartographer-*) echo "Image $image is missing. Build it first (docker compose build)." >&2; exit 1 ;;
      *) docker pull "$image" ;;
    esac
  fi
done

name="cartographer-$version-offline"
dir="$out/$name"
[ ! -e "$dir" ] || { echo "$dir already exists; remove it or choose another folder." >&2; exit 1; }
mkdir -p "$dir/apps" "$dir/reference" "$dir/log-folder"

echo "Saving images..."
# shellcheck disable=SC2086
docker save $images | gzip -6 > "$dir/images.tar.gz"

cp docker-compose.yml .env.example README.md LICENSE THIRD_PARTY_NOTICES.md "$dir/"
cp -r docs scripts "$dir/"
cp reference/.gitkeep "$dir/reference/"
cp log-folder/.gitkeep "$dir/log-folder/"
# The scanner is built by the operator from distro packages; ship its source only.
cp -r apps/scanner "$dir/apps/"

# Run from the loaded images only: never build or pull, except the operator-built scanner.
{
  echo "# Written by scripts/offline-bundle.sh. Selected by COMPOSE_FILE in .env (see offline.env)."
  echo "services:"
  for svc in $(cfg --profile '*' config --services); do
    [ "$svc" = cartographer-scanner ] && continue
    printf '  %s:\n    build: !reset null\n    pull_policy: never\n' "$svc"
  done
} > "$dir/compose.offline.yml"
printf 'CARTOGRAPHER_VERSION=%s\nCOMPOSE_FILE=docker-compose.yml:compose.offline.yml\n' "$version" > "$dir/offline.env"

{
  echo "Cartographer offline bundle"
  echo "Version: $version"
  echo "Made: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Source commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "AI images: $([ "$with_ai" = 1 ] && echo included || echo not included)"
  echo
  echo "Images:"
  for image in $images; do
    echo "  $image $(docker image inspect --format '{{.Id}}' "$image")"
  done
  echo
  echo "Install: scripts/offline-install.sh, then see docs/install.md (Offline installation)."
} > "$dir/BUNDLE.txt"

(cd "$dir" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C "$out" -cf "$out/$name.tar" "$name"
(cd "$out" && sha256sum "$name.tar" > "$name.tar.sha256")
echo "Bundle: $out/$name.tar ($(du -h "$out/$name.tar" | cut -f1))"

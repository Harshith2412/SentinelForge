#!/usr/bin/env bash
# Build ../SentinelForge_Complete.zip: single SentinelForge/ root, no runtime state, caches, keys or VCS data.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$(cd .. && pwd)/SentinelForge_Complete.zip"
STAGE=$(mktemp -d)
mkdir -p "$STAGE/SentinelForge"
tar --exclude='./.git' --exclude='./var' --exclude='__pycache__' --exclude='*.pyc' --exclude='.pytest_cache' \
    --exclude='.coverage' --exclude='node_modules' --exclude='.venv' --exclude='*.zip' --exclude='*.zip.sha256' --exclude='.ruff_cache' \
    -cf - . | tar -xf - -C "$STAGE/SentinelForge"
mkdir -p "$STAGE/SentinelForge/var" && printf 'Runtime state directory (created by make sim-up). Intentionally empty in the package.\n' > "$STAGE/SentinelForge/var/README.txt"
# refuse to package key material
if grep -rlE -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$STAGE/SentinelForge" ; then echo "private key material in package"; exit 1; fi
( cd "$STAGE/SentinelForge" && find . -type f ! -name PACKAGE_MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > PACKAGE_MANIFEST.sha256 )
rm -f "$OUT"
( cd "$STAGE" && zip -qr -X "$OUT" SentinelForge )
( cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256" )
unzip -tq "$OUT"
rm -rf "$STAGE"
echo "package: $OUT"; cat "$OUT.sha256"
